"""
web_app.py - DroidShield Web UI
Simple Flask web interface for non-technical users.
Upload APK or paste suspicious link and get instant results.
"""

from flask import Flask, render_template, request, jsonify
import os
import tempfile
from apk_scanner import APKScanner
from phishing_scanner import scan_message, scan_url
from virustotal import scan_with_virustotal
from audit import audit_manager

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50MB max upload
UPLOAD_FOLDER = tempfile.gettempdir()


@app.route('/')
def home():
    return render_template('index.html')


@app.route('/scan-apk', methods=['POST'])
def scan_apk():
    if 'apk_file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files['apk_file']
    if file.filename == '':
        return jsonify({"error": "No file selected"}), 400

    if not file.filename.endswith('.apk'):
        return jsonify({"error": "Please upload an APK file"}), 400

    # Save uploaded file temporarily
    temp_path = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(temp_path)

    try:
        # Run APK scan
        scanner = APKScanner(temp_path)
        apk_results = scanner.scan()

        # Run VirusTotal scan
        vt_results = scan_with_virustotal(temp_path)

        # Log to audit
        audit_manager.log_apk_scan(file.filename, apk_results)
        if vt_results and vt_results.get('hash'):
            audit_manager.log_virustotal_scan(file.filename, vt_results.get('hash'), vt_results)

        return jsonify({
            "success": True,
            "apk_results": apk_results,
            "vt_results": vt_results
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


@app.route('/scan-link', methods=['POST'])
def scan_link():
    data = request.get_json()
    message = data.get('message', '').strip()

    if not message:
        return jsonify({"error": "Please enter a message or URL"}), 400

    try:
        results = scan_message(message)
        
        # Log to audit
        audit_manager.log_phishing_scan(message, results)
        
        return jsonify({"success": True, "results": results})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/audit')
def audit_page():
    """Serve the audit log dashboard."""
    return render_template('audit.html')


@app.route('/api/audit/logs', methods=['GET'])
def get_audit_logs():
    """API endpoint to fetch audit logs with stats."""
    limit = request.args.get('limit', 100, type=int)
    scan_type = request.args.get('type', None)
    
    logs = audit_manager.get_logs(limit=limit, scan_type=scan_type)
    stats = audit_manager.get_stats()
    
    return jsonify({
        "success": True,
        "logs": logs,
        "stats": stats
    })


@app.route('/api/audit/clear', methods=['POST'])
def clear_audit_logs():
    """API endpoint to clear all audit logs."""
    audit_manager.clear_logs()
    return jsonify({"success": True, "message": "All audit logs cleared"})


@app.route('/api/audit/export', methods=['GET'])
def export_audit_logs():
    """API endpoint to export audit logs as JSON."""
    audit_manager.export_logs("audit_export.json")
    return jsonify({"success": True, "message": "Logs exported to audit_export.json"})


if __name__ == '__main__':
    print("\n🛡️  DroidShield Web UI Starting...")
    print("📡  Open your browser and go to: http://localhost:5000")
    print("📋 View audit logs at: http://localhost:5000/audit")
    print("Press Ctrl+C to stop\n")
    app.run(debug=True, port=5000)
