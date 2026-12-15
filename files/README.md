# 🛡️ Android RAT Detector

A Python CLI tool that detects Remote Access Trojans (RATs) like AndroRAT
through **APK static analysis** and **live network monitoring**.

---

## 📦 Installation

```bash
git clone <your-repo>
cd rat_detector
pip install -r requirements.txt
```

---

## 🚀 Usage

### 1. Scan an APK file
```bash
python main.py scan-apk path/to/app.apk
```

### 2. Monitor network connections
```bash
python main.py scan-network --duration 60
```
> Run with `sudo` for full visibility into all processes.

### 3. Full scan (APK + Network together)
```bash
python main.py full-scan path/to/app.apk --duration 30
```

### 4. Save report to a file
```bash
python main.py full-scan app.apk --output report.txt
```

---

## 🔍 What It Detects

### APK Scanner
- Dangerous permissions: `RECORD_AUDIO`, `CAMERA`, `READ_SMS`, `ACCESS_FINE_LOCATION`, etc.
- Suspicious permission combinations (e.g., CAMERA + INTERNET = possible remote spy cam)
- Boot persistence (`RECEIVE_BOOT_COMPLETED` + `INTERNET`)
- Risk scoring (0–100) with CRITICAL / HIGH / MEDIUM / LOW levels

### Network Analyzer
- Connections on known RAT ports (4444, 5555, 1604, 31337, etc.)
- Connections from unknown/hidden processes
- Live monitoring with real-time alerts

---

## ⚠️ Legal Notice

This tool is for **defensive and educational purposes only**.
Only scan APKs and networks you own or have explicit permission to test.

---

## 🛠️ Built With
- Python 3.8+
- `psutil` — network and process monitoring
- `zipfile` + `re` — APK manifest parsing
