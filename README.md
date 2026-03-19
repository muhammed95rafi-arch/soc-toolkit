# 🛡 SOC Analyst Toolkit

A comprehensive, modular security operations toolkit built for SOC analysts. Combines log analysis, threat intelligence lookups, phishing email detection, and incident response playbooks — all in one CLI + Web Dashboard.

> **Built as a portfolio project demonstrating SOC analyst skills: log analysis, IOC detection, threat intelligence, and incident response.**

---

## 🚀 Features

| Module | Description |
|--------|-------------|
| 📄 **Log Analyzer** | Parse Apache, Auth, Syslog files — detect SQLi, XSS, path traversal, brute force, scanners |
| 🛡 **Threat Intel** | IP/URL/Hash lookups via VirusTotal & AbuseIPDB APIs (demo mode included) |
| 📧 **Email Analyzer** | SPF/DKIM/DMARC checks, lookalike domain detection, phishing scoring |
| 🚨 **Incident Response** | Structured IR playbooks for Phishing, Malware, Brute Force, Data Breach |
| 🌐 **Web Dashboard** | Full browser-based dashboard with all modules |
| 🔧 **Bash Scripts** | Quick log scanning, IOC extraction, system triage |

---

## 📦 Installation

```bash
git clone https://github.com/YOUR_USERNAME/soc-toolkit.git
cd soc-toolkit
pip install -r requirements.txt
```

---

## 🖥 Usage

### CLI

```bash
# Log Analysis
python soc_toolkit.py logs -f /var/log/apache2/access.log -t apache
python soc_toolkit.py logs  # demo mode

# Threat Intelligence
python soc_toolkit.py threat -i 45.33.32.156
python soc_toolkit.py threat -u http://malicious.xyz/payload.exe
python soc_toolkit.py threat --hash 44d88612fea8a8f36de82e1278abb02f

# Email Analysis
python soc_toolkit.py email -f suspicious.eml
python soc_toolkit.py email  # demo mode

# Incident Response
python soc_toolkit.py incident -t phishing
python soc_toolkit.py incident -t malware --generate-report
python soc_toolkit.py incident -t brute-force
python soc_toolkit.py incident -t data-breach

# Web Dashboard
python soc_toolkit.py web --port 5000
```

### Bash Scripts

```bash
chmod +x scripts/soc.sh

./scripts/soc.sh scan-logs /var/log/apache2/access.log
./scripts/soc.sh extract-iocs malware_report.txt
./scripts/soc.sh triage          # Linux system triage
./scripts/soc.sh hash-file suspicious_binary
./scripts/soc.sh web             # Launch web dashboard
```

---

## 🌐 Web Dashboard

```bash
python soc_toolkit.py web
# Open: http://127.0.0.1:5000
```

Features:
- Real-time log analysis with threat visualization
- IOC lookup (IP / URL / Hash)
- Phishing email analyzer with risk scoring
- Interactive IR playbooks with IOC collection checklists

---

## 🔑 API Keys (Optional)

The toolkit runs in **demo mode** without API keys. For live threat data:

```bash
# Set environment variables
export VT_API_KEY="your_virustotal_key"
export ABUSEIPDB_KEY="your_abuseipdb_key"
```

Get free API keys:
- [VirusTotal](https://www.virustotal.com/gui/join-us)
- [AbuseIPDB](https://www.abuseipdb.com/register)

---

## 📁 Project Structure

```
soc-toolkit/
├── soc_toolkit.py          # Main CLI entry point
├── requirements.txt
├── core/
│   ├── log_analyzer.py     # Log parsing & threat detection
│   ├── threat_intel.py     # IP/URL/Hash lookups
│   ├── email_analyzer.py   # Phishing detection
│   └── incident_response.py # IR playbooks
├── web/
│   ├── app.py              # Flask backend
│   └── templates/
│       └── dashboard.html  # Web dashboard UI
├── scripts/
│   └── soc.sh              # Bash automation scripts
└── reports/                # Generated IR reports (JSON)
```

---

## 🔍 Detection Capabilities

**Log Analyzer detects:**
- SQL Injection (`UNION SELECT`, `OR 1=1`, `xp_cmdshell`)
- Cross-Site Scripting (`<script>`, `onerror=`, `javascript:`)
- Path Traversal (`../`, `/etc/passwd`, `boot.ini`)
- Brute Force (repeated auth failures)
- Security Scanners (Nmap, Nikto, SQLMap signatures)
- Webshell commands

**Email Analyzer checks:**
- SPF / DKIM / DMARC authentication
- Reply-To domain mismatch
- Brand impersonation / lookalike domains
- Urgency and credential harvesting language
- IP-based links and suspicious TLDs

---

## 📋 IR Playbooks Included

- 🎣 **Phishing** — Header analysis, containment, mailbox cleanup
- ☠ **Malware** — Isolation, forensics, eradication, reimaging
- 🔐 **Brute Force** — IP blocking, lockout policy, MFA enforcement
- 💀 **Data Breach** — Legal notification, regulatory reporting, remediation

---

## ⚠️ Disclaimer

This tool is for **authorized security testing and educational purposes only**. Always obtain proper authorization before using on any system or network. The author is not responsible for misuse.

---

## 📄 License

MIT License — see [LICENSE](LICENSE)

---

*Built with Python 3, Flask, Rich | Designed for SOC analyst portfolios*
