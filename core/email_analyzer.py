"""
Email Analyzer Module
Analyzes email headers and content for phishing indicators,
spoofing attempts, and malicious attachments.
"""

import re
import json
import email
import hashlib
from datetime import datetime
from email import policy
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

DEMO_EMAIL_HEADERS = """From: "PayPal Security" <security@paypa1-alerts.com>
To: victim@company.com
Subject: URGENT: Your account has been limited - Action Required!
Date: Thu, 14 Mar 2024 03:22:11 +0000
Message-ID: <random123@paypa1-alerts.com>
Reply-To: support@paypa1-alerts.ru
X-Originating-IP: 45.33.32.156
X-Mailer: The Bat! 9.3
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8
Received: from mail.paypa1-alerts.com (45.33.32.156) by mx.company.com
Authentication-Results: mx.company.com; spf=fail (sender IP is 45.33.32.156);
 dkim=none; dmarc=fail
"""

DEMO_EMAIL_BODY = """
<html><body>
Dear PayPal Customer,<br><br>
We have <b>limited your account</b> due to suspicious activity.<br>
Click here to verify: <a href="http://paypa1-alerts.com/verify?token=abc123">
http://paypa1-alerts.com/verify?token=abc123</a><br><br>
If you do not verify within 24 hours, your account will be <b>permanently suspended</b>.<br><br>
© PayPal Holdings Inc. All rights reserved.
</body></html>
"""

PHISHING_INDICATORS = {
    "urgency_keywords": [
        r"(?i)(urgent|immediately|action required|act now|expires|suspended|limited|verify now|24 hours|warning)"
    ],
    "credential_harvest": [
        r"(?i)(click here|login|verify|confirm|update.*account|enter.*password|sign in)"
    ],
    "financial_lure": [
        r"(?i)(account.*limited|suspicious.*activity|unauthorized|transaction|refund|payment failed)"
    ],
    "suspicious_links": [
        r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
        r"(?i)(bit\.ly|tinyurl|goo\.gl|ow\.ly|t\.co)/",
        r"(?i)\.(ru|cn|tk|ml|ga|cf|pw|top|xyz)/"
    ]
}

BRAND_SPOOFS = [
    "paypal", "amazon", "microsoft", "google", "apple", "netflix",
    "bank", "fedex", "ups", "irs", "usps", "linkedin", "facebook"
]


class EmailAnalyzer:
    def __init__(self):
        self.findings = []
        self.risk_score = 0

    def run(self, args):
        console.print("\n[bold cyan]📧 EMAIL ANALYZER MODULE[/bold cyan]\n")

        headers_raw = ""
        body_raw = ""

        if args.file and __import__("os").path.exists(args.file):
            with open(args.file, "r", errors="ignore") as f:
                raw_email = f.read()
            msg = email.message_from_string(raw_email, policy=policy.default)
            headers_raw = str(msg)
            body_raw = self._extract_body(msg)
        elif args.headers:
            headers_raw = args.headers
        else:
            console.print("[yellow]⚠ No email provided — Running DEMO mode[/yellow]\n")
            headers_raw = DEMO_EMAIL_HEADERS
            body_raw = DEMO_EMAIL_BODY

        self._analyze_headers(headers_raw)
        self._analyze_body(body_raw)
        self._display_results(headers_raw)

    def _extract_body(self, msg):
        body = ""
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() in ["text/plain", "text/html"]:
                    body += part.get_content()
        else:
            body = msg.get_content()
        return body

    def _analyze_headers(self, headers):
        # SPF/DKIM/DMARC checks
        if re.search(r"spf=fail", headers, re.I):
            self._add_finding("CRITICAL", "SPF Fail", "Sender IP not authorized by domain SPF record")
        elif re.search(r"spf=pass", headers, re.I):
            self._add_finding("INFO", "SPF Pass", "SPF validation passed")

        if re.search(r"dkim=none|dkim=fail", headers, re.I):
            self._add_finding("HIGH", "DKIM Missing/Failed", "Email not signed with DKIM")

        if re.search(r"dmarc=fail", headers, re.I):
            self._add_finding("CRITICAL", "DMARC Fail", "DMARC policy violated — likely spoofed sender")

        # Reply-To mismatch
        from_match = re.search(r"From:.*<(.+?)>", headers)
        reply_match = re.search(r"Reply-To:.*<(.+?)>", headers)
        if from_match and reply_match:
            from_domain = from_match.group(1).split("@")[-1] if "@" in from_match.group(1) else ""
            reply_domain = reply_match.group(1).split("@")[-1] if "@" in reply_match.group(1) else ""
            if from_domain and reply_domain and from_domain != reply_domain:
                self._add_finding("HIGH", "Reply-To Mismatch",
                    f"From domain '{from_domain}' ≠ Reply-To domain '{reply_domain}'")

        # Lookalike domain detection
        from_addr = re.search(r"From:.*?(\S+@\S+)", headers)
        if from_addr:
            addr = from_addr.group(1).lower().strip("<>")
            for brand in BRAND_SPOOFS:
                if brand in addr:
                    domain = addr.split("@")[-1] if "@" in addr else addr
                    if not domain.startswith(brand + "."):
                        self._add_finding("CRITICAL", "Brand Impersonation",
                            f"Lookalike domain detected: '{domain}' spoofing '{brand}'")
                    break

        # Suspicious originating IP
        ip_match = re.search(r"X-Originating-IP:\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", headers)
        if ip_match:
            ip = ip_match.group(1)
            self._add_finding("MEDIUM", "Suspicious Originating IP",
                f"Email originated from: {ip} — verify with threat intel")

        # Suspicious mailer
        mailer_match = re.search(r"X-Mailer:\s*(.+)", headers)
        if mailer_match:
            mailer = mailer_match.group(1)
            suspicious_mailers = ["The Bat!", "Lotus Notes", "Evolution"]
            for sm in suspicious_mailers:
                if sm.lower() in mailer.lower():
                    self._add_finding("LOW", "Unusual Mail Client",
                        f"Unusual email client: {mailer}")

    def _analyze_body(self, body):
        if not body:
            return

        for indicator_type, patterns in PHISHING_INDICATORS.items():
            for pattern in patterns:
                matches = re.findall(pattern, body)
                if matches:
                    self._add_finding("MEDIUM", f"Phishing Pattern: {indicator_type.replace('_', ' ').title()}",
                        f"Found: {', '.join(set(str(m) for m in matches[:3]))}")

        # Extract and analyze links
        links = re.findall(r'https?://[^\s<>"\']+', body)
        for link in links:
            if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', link):
                self._add_finding("HIGH", "IP-Based Link", f"Link uses raw IP: {link[:80]}")

    def _add_finding(self, severity, title, detail):
        scores = {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 10, "LOW": 5, "INFO": 0}
        self.risk_score = min(100, self.risk_score + scores.get(severity, 0))
        self.findings.append({"severity": severity, "title": title, "detail": detail})

    def _display_results(self, headers):
        # Extract basic info for display
        from_match = re.search(r"From:\s*(.+)", headers)
        subject_match = re.search(r"Subject:\s*(.+)", headers)
        date_match = re.search(r"Date:\s*(.+)", headers)

        console.print(Panel(
            f"[bold]From:[/bold]    {from_match.group(1).strip() if from_match else 'Unknown'}\n"
            f"[bold]Subject:[/bold] {subject_match.group(1).strip() if subject_match else 'Unknown'}\n"
            f"[bold]Date:[/bold]    {date_match.group(1).strip() if date_match else 'Unknown'}",
            title="📨 Email Details",
            border_style="blue"
        ))

        # Risk score
        risk_level = "CRITICAL" if self.risk_score >= 75 else \
                     "HIGH" if self.risk_score >= 50 else \
                     "MEDIUM" if self.risk_score >= 25 else "LOW"
        
        risk_colors = {"CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow", "LOW": "green"}
        color = risk_colors[risk_level]
        
        console.print(f"\n[bold]📊 Phishing Risk Score:[/bold] [{color}]{self.risk_score}/100 ({risk_level})[/{color}]\n")

        if not self.findings:
            console.print("[green]✅ No phishing indicators detected[/green]")
            return

        table = Table(title="🚩 Phishing Indicators", border_style="red")
        table.add_column("Severity", style="bold", width=10)
        table.add_column("Indicator", style="bold")
        table.add_column("Details")

        sev_colors = {"CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow", "LOW": "green", "INFO": "blue"}
        
        for f in self.findings:
            c = sev_colors.get(f["severity"], "white")
            if f["severity"] != "INFO":
                table.add_row(
                    f"[{c}]{f['severity']}[/{c}]",
                    f["title"],
                    f["detail"]
                )

        console.print(table)

    def get_summary(self, headers=None, body=None):
        """For web dashboard."""
        self.findings = []
        self.risk_score = 0
        self._analyze_headers(headers or DEMO_EMAIL_HEADERS)
        self._analyze_body(body or DEMO_EMAIL_BODY)
        return {
            "risk_score": self.risk_score,
            "findings": self.findings,
            "indicator_count": len([f for f in self.findings if f["severity"] != "INFO"])
        }
