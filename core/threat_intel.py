"""
Threat Intelligence Module
Checks IPs, URLs, and file hashes against threat intelligence sources.

APIs used (free tier):
  - VirusTotal  : hash / URL / IP lookups  (500 req/day free)
  - AbuseIPDB   : IP reputation & reports  (1000 req/day free)

Falls back to pattern-based demo mode when keys are absent.
"""

import re
import json
import urllib.request
import urllib.parse
import urllib.error
import base64
import ipaddress
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

# ── demo data ─────────────────────────────────────────────────────────────────
DEMO_IPS = {
    "45.33.32.156": {
        "abuse_score": 92, "country": "US", "isp": "Linode LLC",
        "reports": 847, "last_seen": "2024-03-15",
        "categories": ["Port Scan", "Brute Force", "SSH Attack"],
        "vt_detections": 12, "vt_total": 94, "known_malicious": True,
    },
    "203.0.113.42": {
        "abuse_score": 78, "country": "CN", "isp": "Unknown ISP",
        "reports": 234, "last_seen": "2024-03-14",
        "categories": ["Web Spam", "Hacking"],
        "vt_detections": 8, "vt_total": 94, "known_malicious": True,
    },
    "192.168.1.100": {
        "abuse_score": 0, "country": "Private", "isp": "Private Network",
        "reports": 0, "last_seen": "N/A", "categories": [],
        "vt_detections": 0, "vt_total": 0, "known_malicious": False,
    },
}

DEMO_HASHES = {
    "d41d8cd98f00b204e9800998ecf8427e": {
        "name": "Empty File", "detections": 0,
        "total": 75, "malicious": False, "family": "N/A",
    },
    "44d88612fea8a8f36de82e1278abb02f": {
        "name": "EICAR Test File", "detections": 71,
        "total": 75, "malicious": True, "family": "EICAR-Test-File",
    },
}

MALICIOUS_URL_PATTERNS = [
    r"(?i)(malware|phishing|hack|exploit|payload|c2|botnet)",
    r"(?i)(free.*bitcoin|winner|claim.*prize|urgent.*action)",
    r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/[a-zA-Z]{3,}\.(?:exe|php|sh|bat)",
]
SUSPICIOUS_TLDS = [".xyz", ".tk", ".ml", ".ga", ".cf", ".pw", ".top", ".ru"]

PRIVATE_NETS = [
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
]

ABUSEIPDB_CATEGORIES = {
    1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders",
    4: "DDoS Attack", 5: "FTP Brute-Force", 6: "Ping of Death",
    7: "Phishing", 8: "Fraud VoIP", 9: "Open Proxy",
    10: "Web Spam", 11: "Email Spam", 12: "Blog Spam",
    13: "VPN IP", 14: "Port Scan", 15: "Hacking",
    16: "SQL Injection", 17: "Spoofing", 18: "Brute-Force",
    19: "Bad Web Bot", 20: "Exploited Host", 21: "Web App Attack",
    22: "SSH", 23: "IoT Targeted",
}


# ── HTTP helpers ──────────────────────────────────────────────────────────────

def _get(url, headers=None, timeout=10):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read())
        except Exception:
            body = {}
        return e.code, body
    except Exception as e:
        raise RuntimeError(str(e))


def _is_private(ip_str):
    try:
        ip = ipaddress.IPv4Address(ip_str)
        return any(ip in net for net in PRIVATE_NETS)
    except ValueError:
        return False


# ── Main class ────────────────────────────────────────────────────────────────

class ThreatIntel:
    def __init__(self, vt_api_key=None, abuseipdb_key=None):
        if vt_api_key is None or abuseipdb_key is None:
            try:
                from core.config import get_vt_key, get_abuseipdb_key
                vt_api_key = vt_api_key or get_vt_key()
                abuseipdb_key = abuseipdb_key or get_abuseipdb_key()
            except ImportError:
                pass

        self.vt_key = vt_api_key
        self.abuse_key = abuseipdb_key
        self.demo_mode = not (self.vt_key or self.abuse_key)

    # ── run ───────────────────────────────────────────────────────────────────

    def run(self, args):
        console.print("\n[bold cyan]🛡 THREAT INTELLIGENCE MODULE[/bold cyan]\n")
        self._print_status()

        results = {}
        if getattr(args, "ip", None):
            results["ip"] = self.check_ip(args.ip)
        if getattr(args, "url", None):
            results["url"] = self.check_url(args.url)
        if getattr(args, "hash", None):
            results["hash"] = self.check_hash(args.hash)

        if not results:
            console.print("[yellow]No IOC specified — running demo checks...[/yellow]\n")
            self.check_ip("45.33.32.156")
            self.check_url("http://malware-download.xyz/payload.exe")
            self.check_hash("44d88612fea8a8f36de82e1278abb02f")

        return results

    # ── IP ────────────────────────────────────────────────────────────────────

    def check_ip(self, ip_str):
        console.print(f"[bold]🔍 IP:[/bold] [cyan]{ip_str}[/cyan]")

        try:
            ipaddress.IPv4Address(ip_str)
        except ValueError:
            console.print(f"[red]✗ Invalid IP: {ip_str}[/red]")
            return None

        if _is_private(ip_str):
            r = {"ip": ip_str, "type": "Private", "risk": "LOW",
                 "malicious": False, "message": "Private/internal IP"}
            self._show_ip(r)
            return r

        data = None
        source_parts = []

        # AbuseIPDB
        if self.abuse_key:
            try:
                data = self._abuseipdb(ip_str)
                source_parts.append("AbuseIPDB")
            except Exception as e:
                console.print(f"[yellow]⚠ AbuseIPDB: {e}[/yellow]")

        # VirusTotal
        vt = None
        if self.vt_key:
            try:
                vt = self._vt_ip(ip_str)
                source_parts.append("VirusTotal")
            except Exception as e:
                console.print(f"[yellow]⚠ VirusTotal: {e}[/yellow]")

        # Demo fallback
        if data is None:
            data = DEMO_IPS.get(ip_str, {
                "abuse_score": 0, "country": "Unknown", "isp": "Unknown",
                "reports": 0, "categories": [], "known_malicious": False,
                "last_seen": "N/A", "vt_detections": 0, "vt_total": 0,
            })
            source_parts = ["demo"]

        if vt:
            data["vt_detections"] = vt.get("detections", 0)
            data["vt_total"] = vt.get("total", 0)
            if vt.get("detections", 0) > 0:
                data["known_malicious"] = True

        score = data.get("abuse_score", 0)
        risk = ("CRITICAL" if score > 75 else "HIGH" if score > 50
                else "MEDIUM" if score > 25 else "LOW")

        result = {"ip": ip_str, "risk": risk,
                  "source": " + ".join(source_parts) or "demo", **data}
        self._show_ip(result)
        return result

    # ── URL ───────────────────────────────────────────────────────────────────

    def check_url(self, url):
        console.print(f"\n[bold]🔍 URL:[/bold] [cyan]{url[:80]}[/cyan]")

        indicators = []
        risk_score = 0
        source_parts = ["pattern-match"]

        # Local pattern checks (always run)
        for pat in MALICIOUS_URL_PATTERNS:
            m = re.search(pat, url)
            if m:
                indicators.append(f"Malicious pattern: {m.group(0)[:50]}")
                risk_score += 25

        for tld in SUSPICIOUS_TLDS:
            if tld in url.lower():
                indicators.append(f"Suspicious TLD: {tld}")
                risk_score += 20

        if re.search(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", url):
            indicators.append("IP-based URL (no domain)")
            risk_score += 30

        risk_score = min(risk_score, 100)

        # VirusTotal
        vt = None
        if self.vt_key:
            try:
                vt = self._vt_url(url)
                source_parts.insert(0, "VirusTotal")
                det = vt.get("detections", 0)
                tot = vt.get("total", 1)
                if det > 0:
                    indicators.insert(0, f"VirusTotal: {det}/{tot} engines flagged")
                    risk_score = max(risk_score, int(det / tot * 100))
            except Exception as e:
                console.print(f"[yellow]⚠ VirusTotal: {e}[/yellow]")

        risk_score = min(risk_score, 100)
        risk = ("CRITICAL" if risk_score >= 75 else "HIGH" if risk_score >= 50
                else "MEDIUM" if risk_score >= 25 else "LOW")

        result = {
            "url": url, "risk": risk, "risk_score": risk_score,
            "indicators": indicators, "malicious": risk_score >= 50,
            "source": " + ".join(source_parts),
            "vt_detections": vt.get("detections") if vt else None,
            "vt_total": vt.get("total") if vt else None,
        }
        self._show_url(result)
        return result

    # ── Hash ──────────────────────────────────────────────────────────────────

    def check_hash(self, file_hash):
        console.print(f"\n[bold]🔍 Hash:[/bold] [cyan]{file_hash}[/cyan]")
        hash_type = {32: "MD5", 40: "SHA1", 64: "SHA256"}.get(len(file_hash), "Unknown")
        source = "demo"
        data = None

        if self.vt_key:
            try:
                data = self._vt_hash(file_hash)
                source = "VirusTotal"
            except Exception as e:
                console.print(f"[yellow]⚠ VirusTotal: {e}[/yellow]")

        if data is None:
            data = DEMO_HASHES.get(file_hash.lower(), {
                "name": "Unknown", "detections": 0,
                "total": 0, "malicious": False, "family": "N/A",
            })
            source = "demo"

        result = {"hash": file_hash, "hash_type": hash_type,
                  "source": source, **data}
        self._show_hash(result)
        return result

    # ── VirusTotal API ────────────────────────────────────────────────────────

    def _vt_hash(self, h):
        status, body = _get(
            f"https://www.virustotal.com/api/v3/files/{h}",
            headers={"x-apikey": self.vt_key},
        )
        if status == 404:
            return {"name": "Not in VT database", "detections": 0,
                    "total": 0, "malicious": False, "family": "N/A"}
        if status == 429:
            raise RuntimeError("Rate limit — wait 1 min (free: 4 req/min)")
        if status != 200:
            raise RuntimeError(f"HTTP {status}")
        attrs = body["data"]["attributes"]
        stats = attrs.get("last_analysis_stats", {})
        label = (attrs.get("popular_threat_classification", {})
                     .get("suggested_threat_label", "N/A"))
        return {
            "name": attrs.get("meaningful_name", "Unknown"),
            "detections": stats.get("malicious", 0),
            "total": sum(stats.values()) or 1,
            "malicious": stats.get("malicious", 0) > 0,
            "family": label,
        }

    def _vt_url(self, url):
        # VT v3: URL must be base64url-encoded (no padding)
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        status, body = _get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": self.vt_key},
        )
        if status == 404:
            return {"detections": 0, "total": 0, "note": "Not scanned yet"}
        if status == 429:
            raise RuntimeError("Rate limit — wait 1 min")
        if status != 200:
            raise RuntimeError(f"HTTP {status}")
        stats = body["data"]["attributes"].get("last_analysis_stats", {})
        return {
            "detections": stats.get("malicious", 0),
            "total": sum(stats.values()) or 1,
        }

    def _vt_ip(self, ip):
        status, body = _get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": self.vt_key},
        )
        if status == 429:
            raise RuntimeError("Rate limit — wait 1 min")
        if status != 200:
            raise RuntimeError(f"HTTP {status}")
        stats = body["data"]["attributes"].get("last_analysis_stats", {})
        return {
            "detections": stats.get("malicious", 0),
            "total": sum(stats.values()) or 1,
        }

    # ── AbuseIPDB API ─────────────────────────────────────────────────────────

    def _abuseipdb(self, ip):
        url = (f"https://api.abuseipdb.com/api/v2/check"
               f"?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90&verbose")
        status, body = _get(
            url,
            headers={"Key": self.abuse_key, "Accept": "application/json"},
        )
        if status == 429:
            raise RuntimeError("Rate limit (free: 1000/day)")
        if status == 401:
            raise RuntimeError("Invalid API key")
        if status != 200:
            raise RuntimeError(f"HTTP {status}")

        d = body["data"]
        # Deduplicate categories from reports
        cats = list({
            ABUSEIPDB_CATEGORIES.get(c, str(c))
            for report in d.get("reports", [])
            for c in report.get("categories", [])
        })

        return {
            "abuse_score": d.get("abuseConfidenceScore", 0),
            "country": d.get("countryCode", "Unknown"),
            "isp": d.get("isp", "Unknown"),
            "domain": d.get("domain", ""),
            "usage_type": d.get("usageType", ""),
            "reports": d.get("totalReports", 0),
            "last_seen": (d.get("lastReportedAt") or "Never")[:10],
            "categories": cats[:6],
            "known_malicious": d.get("abuseConfidenceScore", 0) > 50,
            "vt_detections": 0,
            "vt_total": 0,
        }

    # ── display ───────────────────────────────────────────────────────────────

    def _rc(self, risk):
        return {"CRITICAL":"red","HIGH":"orange3",
                "MEDIUM":"yellow","LOW":"green"}.get(risk,"white")

    def _show_ip(self, r):
        c = self._rc(r.get("risk","LOW"))
        t = Table(border_style=c)
        t.add_column("Property", style="bold")
        t.add_column("Value")
        rows = [
            ("IP Address", r["ip"]),
            ("Data Source", r.get("source","demo")),
            ("Risk Level", f"[{c}]{r.get('risk','N/A')}[/{c}]"),
            ("Malicious", "🔴 YES" if r.get("malicious") else "🟢 NO"),
        ]
        for k, label in [("country","Country"),("isp","ISP"),("domain","Domain"),
                          ("usage_type","Usage Type"),("abuse_score","Abuse Score"),
                          ("reports","Abuse Reports"),("last_seen","Last Reported")]:
            v = r.get(k)
            if v:
                rows.append((label, f"{v}/100" if k=="abuse_score" else str(v)))
        if r.get("categories"):
            rows.append(("Attack Types", ", ".join(r["categories"])))
        if r.get("vt_detections") is not None:
            rows.append(("VT Detections",
                         f"{r['vt_detections']}/{r.get('vt_total',0)}"))
        for row in rows:
            t.add_row(*row)
        console.print(t)

    def _show_url(self, r):
        c = self._rc(r["risk"])
        t = Table(border_style=c)
        t.add_column("Property", style="bold")
        t.add_column("Value")
        t.add_row("URL", r["url"][:80])
        t.add_row("Data Source", r.get("source","pattern"))
        t.add_row("Risk Level", f"[{c}]{r['risk']}[/{c}]")
        t.add_row("Risk Score", f"{r['risk_score']}/100")
        t.add_row("Malicious", "🔴 YES" if r["malicious"] else "🟢 NO")
        if r.get("vt_detections") is not None:
            t.add_row("VT Detections",
                      f"{r['vt_detections']}/{r.get('vt_total',0)}")
        if r.get("indicators"):
            t.add_row("Indicators", "\n".join(r["indicators"]))
        console.print(t)

    def _show_hash(self, r):
        c = "red" if r.get("malicious") else "green"
        t = Table(border_style=c)
        t.add_column("Property", style="bold")
        t.add_column("Value")
        t.add_row("Hash", r["hash"])
        t.add_row("Type", r.get("hash_type","Unknown"))
        t.add_row("Data Source", r.get("source","demo"))
        t.add_row("Malicious", "🔴 YES" if r.get("malicious") else "🟢 NO")
        t.add_row("File Name", r.get("name","Unknown"))
        t.add_row("Detections", f"{r.get('detections',0)}/{r.get('total',0)}")
        if r.get("family") and r["family"] not in ("N/A",""):
            t.add_row("Malware Family", f"[red]{r['family']}[/red]")
        console.print(t)

    def _print_status(self):
        lines = []
        lines.append(("[green]✓ VirusTotal[/green]  — LIVE" if self.vt_key
                      else "[yellow]✗ VirusTotal[/yellow]  — demo  (set VT_API_KEY in .env)"))
        lines.append(("[green]✓ AbuseIPDB[/green]   — LIVE" if self.abuse_key
                      else "[yellow]✗ AbuseIPDB[/yellow]   — demo  (set ABUSEIPDB_KEY in .env)"))
        console.print(Panel("\n".join(lines), title="API Status", border_style="dim"))
        console.print()

    def get_api_status(self):
        return {
            "virustotal": bool(self.vt_key),
            "abuseipdb": bool(self.abuse_key),
            "demo_mode": self.demo_mode,
        }

    def get_summary(self, targets=None):
        if not targets:
            targets = {"ip": "45.33.32.156"}
        results = []
        if "ip" in targets:
            r = self.check_ip(targets["ip"])
            if r:
                results.append(r)
        return results
