# Advanced Nmap Network Scanner

## 📌 Project Overview

This is a **Python-based CLI tool** that uses the `python-nmap` library to run **Nmap scans** with predefined profiles. The tool helps perform quick scans, service detection, OS fingerprinting, vulnerability checks, and host discovery.

Scan results are saved into timestamped text files with port details, OS detection (if available), vulnerability findings, and a basic risk summary.

---

## ⚙️ Features

* Multiple **scan profiles**:

  1. Quick Scan – Top 100 ports
  2. Regular Scan – Common service ports with version detection
  3. Intense Scan – All ports + OS detection
  4. Intense Scan + Vulnerability Scripts
  5. Custom Safe Scan – Important ports + vuln scripts
  6. Network Discovery – Ping sweep to find live hosts

* **Host/IP validation**

* **Interactive CLI** (prompts for hosts and scan type)

* **Report generation** with:

  * Port/Service details
  * OS detection (if available)
  * Vulnerability script results (if enabled)
  * Security summary and scan statistics

---

## 🏗️ Requirements

* Python 3.8+
* [Nmap](https://nmap.org/download.html) installed and available in system PATH
* Python package:

  ```bash
  pip install python-nmap
  ```

---

## 🚀 Usage

Run the script:

```bash
python network_scanner.py
```

Follow the prompts:

1. Enter one or more host IPs/hostnames (comma-separated).
2. Choose a scan profile (1–6).
3. Wait for the scan to complete.

Results will be saved to a `.txt` file named like:

```
nmap_quick_scan_192_168_1_7_20250830_232051.txt
```

---

## 📂 Output Example (Report Sections)

* **Target Metadata** (host, scan profile, arguments)
* **Port Scan Results** (state, service, version)
* **OS Detection** (if available)
* **Vulnerability Details** (if scripts enabled)
* **Security Summary** (risk level based on open ports)
* **Scan Statistics** (time taken, ports scanned)

---

## ⚠️ Disclaimer

This tool is for **educational and authorized testing only**.
Do not scan systems without explicit permission.

---
