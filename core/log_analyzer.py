"""
Log Analyzer Module
Parses and analyzes Apache, Windows Event, Syslog, and Auth logs
for suspicious activity and threat indicators.
"""

import re
import json
import os
from datetime import datetime
from collections import defaultdict, Counter
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

console = Console()

# Threat signatures
SUSPICIOUS_PATTERNS = {
    "sql_injection": [
        r"(?i)(union\s+select|select\s+\*|drop\s+table|insert\s+into|delete\s+from)",
        r"(?i)(or\s+1=1|and\s+1=1|'\s+or\s+'|--\s*$)",
        r"(?i)(xp_cmdshell|exec\s*\(|execute\s*\()"
    ],
    "xss": [
        r"(?i)(<script|javascript:|onerror=|onload=|<iframe)",
        r"(?i)(alert\s*\(|document\.cookie|window\.location)"
    ],
    "path_traversal": [
        r"(\.\./|\.\.\\|%2e%2e%2f|%252e%252e%252f)",
        r"(/etc/passwd|/etc/shadow|/proc/self|boot\.ini)"
    ],
    "brute_force": [
        r"(?i)(failed password|authentication failure|invalid credentials|login failed)"
    ],
    "scanner": [
        r"(?i)(nmap|nikto|sqlmap|burpsuite|masscan|zap|metasploit)",
        r"(?i)(python-requests|curl/|wget/|libwww-perl)"
    ],
    "shell_commands": [
        r"(?i)(cmd\.exe|powershell|/bin/bash|/bin/sh|wget\s+http|curl\s+http)",
        r"(?i)(nc\s+-|netcat|reverse\s+shell)"
    ]
}

DEMO_LOGS = {
    "apache": """192.168.1.100 - - [15/Mar/2024:10:23:01 +0000] "GET /index.php HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
10.0.0.45 - - [15/Mar/2024:10:23:15 +0000] "GET /admin/login.php?id=1' OR '1'='1 HTTP/1.1" 403 521 "-" "sqlmap/1.7"
45.33.32.156 - - [15/Mar/2024:10:23:22 +0000] "GET /etc/passwd HTTP/1.1" 404 209 "-" "curl/7.68.0"
192.168.1.105 - - [15/Mar/2024:10:24:01 +0000] "POST /wp-login.php HTTP/1.1" 401 1021 "-" "python-requests/2.28"
192.168.1.105 - - [15/Mar/2024:10:24:03 +0000] "POST /wp-login.php HTTP/1.1" 401 1021 "-" "python-requests/2.28"
192.168.1.105 - - [15/Mar/2024:10:24:05 +0000] "POST /wp-login.php HTTP/1.1" 401 1021 "-" "python-requests/2.28"
192.168.1.105 - - [15/Mar/2024:10:24:07 +0000] "POST /wp-login.php HTTP/1.1" 200 3021 "-" "python-requests/2.28"
172.16.0.99 - - [15/Mar/2024:10:25:11 +0000] "GET /shell.php?cmd=cat%20/etc/passwd HTTP/1.1" 200 891 "-" "Mozilla/5.0"
203.0.113.42 - - [15/Mar/2024:10:26:33 +0000] "GET /../../../windows/system32/cmd.exe HTTP/1.1" 400 521 "-" "nikto/2.1.6"
192.168.1.100 - - [15/Mar/2024:10:27:01 +0000] "GET /images/logo.png HTTP/1.1" 200 8921 "-" "Mozilla/5.0"
""",
    "auth": """Mar 15 10:15:01 server sshd[1234]: Failed password for root from 45.33.32.156 port 52341 ssh2
Mar 15 10:15:03 server sshd[1234]: Failed password for root from 45.33.32.156 port 52342 ssh2
Mar 15 10:15:05 server sshd[1234]: Failed password for admin from 45.33.32.156 port 52343 ssh2
Mar 15 10:15:07 server sshd[1234]: Failed password for ubuntu from 45.33.32.156 port 52344 ssh2
Mar 15 10:15:09 server sshd[1234]: Accepted password for deploy from 192.168.1.10 port 55231 ssh2
Mar 15 10:20:01 server sudo[5678]: user1 : command not allowed ; TTY=pts/0 ; CWD=/home/user1 ; USER=root ; COMMAND=/bin/bash
Mar 15 10:22:33 server sshd[1240]: Invalid user administrator from 203.0.113.42 port 41921
"""
}


class LogAnalyzer:
    def __init__(self):
        self.findings = []
        self.stats = defaultdict(int)
        self.ip_counter = Counter()

    def run(self, args):
        console.print("\n[bold cyan]🔍 LOG ANALYZER MODULE[/bold cyan]\n")

        if args.file and os.path.exists(args.file):
            with open(args.file, "r", errors="ignore") as f:
                log_content = f.read()
            log_type = args.type if args.type != "auto" else self._detect_log_type(log_content)
        else:
            console.print("[yellow]⚠ No log file provided — Running in DEMO mode[/yellow]\n")
            log_type = args.type if args.type != "auto" else "apache"
            log_content = DEMO_LOGS.get(log_type, DEMO_LOGS["apache"])

        console.print(f"[green]📄 Log Type:[/green] [bold]{log_type.upper()}[/bold]")
        console.print(f"[green]📊 Lines:[/green] [bold]{len(log_content.splitlines())}[/bold]\n")

        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
            task = progress.add_task("Analyzing logs...", total=None)
            self._analyze(log_content, log_type)
            progress.update(task, description="[green]Analysis complete!")

        self._display_results(log_type)

        if args.output:
            self._save_report(args.output, log_type)

    def _detect_log_type(self, content):
        if re.search(r'\d+\.\d+\.\d+\.\d+ - -.*HTTP', content):
            return "apache"
        if re.search(r'sshd|sudo|PAM', content):
            return "auth"
        return "syslog"

    def _analyze(self, content, log_type):
        lines = content.splitlines()
        for line in lines:
            self.stats["total_lines"] += 1
            ip = self._extract_ip(line)
            if ip:
                self.ip_counter[ip] += 1

            for threat_type, patterns in SUSPICIOUS_PATTERNS.items():
                for pattern in patterns:
                    if re.search(pattern, line):
                        self.findings.append({
                            "line": line.strip(),
                            "threat": threat_type,
                            "severity": self._get_severity(threat_type),
                            "ip": ip or "unknown",
                            "timestamp": self._extract_timestamp(line)
                        })
                        self.stats[threat_type] += 1
                        break

    def _extract_ip(self, line):
        match = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', line)
        return match.group(1) if match else None

    def _extract_timestamp(self, line):
        match = re.search(r'\[(\d{2}/\w+/\d{4}:\d{2}:\d{2}:\d{2})', line)
        if match:
            return match.group(1)
        match = re.search(r'(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})', line)
        return match.group(1) if match else "unknown"

    def _get_severity(self, threat_type):
        severity_map = {
            "sql_injection": "CRITICAL",
            "shell_commands": "CRITICAL",
            "xss": "HIGH",
            "path_traversal": "HIGH",
            "brute_force": "MEDIUM",
            "scanner": "MEDIUM"
        }
        return severity_map.get(threat_type, "LOW")

    def _display_results(self, log_type):
        # Summary table
        summary = Table(title="📊 Analysis Summary", border_style="cyan")
        summary.add_column("Metric", style="bold")
        summary.add_column("Value", style="green")
        summary.add_row("Total Lines Analyzed", str(self.stats["total_lines"]))
        summary.add_row("Threats Detected", str(len(self.findings)))
        summary.add_row("Unique IPs", str(len(self.ip_counter)))
        console.print(summary)
        console.print()

        if not self.findings:
            console.print("[green]✅ No threats detected![/green]")
            return

        # Threats table
        threat_table = Table(title="🚨 Detected Threats", border_style="red")
        threat_table.add_column("Severity", style="bold")
        threat_table.add_column("Threat Type", style="bold")
        threat_table.add_column("Source IP", style="cyan")
        threat_table.add_column("Timestamp")
        threat_table.add_column("Evidence", max_width=60)

        severity_colors = {"CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow", "LOW": "green"}
        
        for f in self.findings:
            color = severity_colors.get(f["severity"], "white")
            threat_table.add_row(
                f"[{color}]{f['severity']}[/{color}]",
                f["threat"].replace("_", " ").title(),
                f["ip"],
                f["timestamp"],
                f["line"][:80] + "..." if len(f["line"]) > 80 else f["line"]
            )

        console.print(threat_table)
        console.print()

        # Top suspicious IPs
        if self.ip_counter:
            ip_table = Table(title="🌐 Top Source IPs", border_style="yellow")
            ip_table.add_column("IP Address", style="cyan")
            ip_table.add_column("Request Count", style="bold")
            ip_table.add_column("Risk")
            
            for ip, count in self.ip_counter.most_common(5):
                risk = "🔴 HIGH" if count > 5 else "🟡 MEDIUM" if count > 2 else "🟢 LOW"
                ip_table.add_row(ip, str(count), risk)
            
            console.print(ip_table)

    def _save_report(self, output_path, log_type):
        report = {
            "timestamp": datetime.now().isoformat(),
            "log_type": log_type,
            "stats": dict(self.stats),
            "findings": self.findings,
            "top_ips": self.ip_counter.most_common(10)
        }
        with open(output_path, "w") as f:
            json.dump(report, f, indent=2)
        console.print(f"\n[green]✅ Report saved to: {output_path}[/green]")

    def get_summary(self):
        """Returns summary dict for web dashboard."""
        return {
            "total_lines": self.stats["total_lines"],
            "threat_count": len(self.findings),
            "unique_ips": len(self.ip_counter),
            "findings": self.findings[:50],
            "top_ips": dict(self.ip_counter.most_common(10))
        }
