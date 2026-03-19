"""
Incident Response Module
Provides structured IR playbooks, checklists, and automated
response guidance for common security incidents.
"""

import json
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.tree import Tree

console = Console()

IR_PLAYBOOKS = {
    "phishing": {
        "name": "Phishing Incident",
        "severity": "HIGH",
        "phases": {
            "identification": [
                "Collect the original email with full headers",
                "Identify all recipients of the phishing email",
                "Check if any links were clicked using proxy/email gateway logs",
                "Determine if credentials were entered on phishing page",
                "Preserve email as .eml file for analysis"
            ],
            "containment": [
                "Block sender domain in email gateway",
                "Block phishing URL in web proxy/DNS",
                "Quarantine similar emails in all mailboxes",
                "Force password reset for any users who clicked",
                "Enable MFA if not already enabled"
            ],
            "eradication": [
                "Remove phishing emails from all mailboxes",
                "Revoke compromised credentials/sessions",
                "Scan endpoints of users who clicked the link",
                "Check for any persistence mechanisms installed"
            ],
            "recovery": [
                "Restore accounts to clean state",
                "Monitor affected accounts for 30 days",
                "Update email filtering rules",
                "Verify no data was exfiltrated"
            ],
            "lessons_learned": [
                "Document timeline and attack vector",
                "Update user security awareness training",
                "Review and improve email filtering rules",
                "Report IOCs to threat intel platforms"
            ]
        },
        "ioc_checklist": [
            "Sender email address",
            "Sender IP address",
            "Phishing URL",
            "Reply-To address",
            "Attachment hash (if any)",
            "Subject line",
            "C2 domains/IPs"
        ]
    },
    "malware": {
        "name": "Malware Infection",
        "severity": "CRITICAL",
        "phases": {
            "identification": [
                "Identify the infected host(s) using EDR/AV alerts",
                "Determine malware family from hash/behavior",
                "Check lateral movement — other hosts accessed?",
                "Review process creation and network connection logs",
                "Capture memory image and disk image if required"
            ],
            "containment": [
                "Isolate infected host from network immediately",
                "Block C2 IP/domains in firewall",
                "Disable compromised user accounts",
                "Block malware hash in AV/EDR across all endpoints",
                "Preserve forensic evidence before remediation"
            ],
            "eradication": [
                "Identify and remove malware persistence (registry, scheduled tasks, services)",
                "Remove all malware components and dropped files",
                "Patch the vulnerability that allowed initial access",
                "Clean or reimage infected host",
                "Verify no additional hosts are infected"
            ],
            "recovery": [
                "Restore from known-good backup",
                "Monitor reimaged host for 72 hours",
                "Re-enable network access after verification",
                "Update AV/EDR signatures",
                "Resume normal operations"
            ],
            "lessons_learned": [
                "Identify initial attack vector",
                "Document dwell time",
                "Submit sample to AV vendors",
                "Update detection rules",
                "Conduct tabletop exercise if critical system affected"
            ]
        },
        "ioc_checklist": [
            "Malware file hash (MD5/SHA1/SHA256)",
            "File name and path",
            "C2 IP addresses and domains",
            "Registry keys modified",
            "Scheduled tasks created",
            "Parent process details",
            "Network connections made"
        ]
    },
    "brute-force": {
        "name": "Brute Force Attack",
        "severity": "MEDIUM",
        "phases": {
            "identification": [
                "Identify source IP(s) from authentication logs",
                "Count failed login attempts per IP/user",
                "Determine if any accounts were successfully compromised",
                "Check geographic origin of attack IPs",
                "Identify targeted usernames (admin, root, etc.)"
            ],
            "containment": [
                "Block source IP(s) in firewall",
                "Implement account lockout policy if not present",
                "Enable CAPTCHA on login pages",
                "Temporarily disable targeted accounts if compromised",
                "Enable geo-blocking if attack from single country"
            ],
            "eradication": [
                "Force password reset on any locked/compromised accounts",
                "Review all recent logins for compromised accounts",
                "Enable MFA for all accounts",
                "Update failed login alerting thresholds"
            ],
            "recovery": [
                "Unlock legitimate accounts",
                "Restore access for affected users",
                "Monitor for continued attack from new IPs",
                "Verify account integrity"
            ],
            "lessons_learned": [
                "Implement stronger password policy",
                "Deploy MFA organization-wide",
                "Set up automated IP blocking on threshold",
                "Review exposed services (disable SSH password auth)"
            ]
        },
        "ioc_checklist": [
            "Attacking IP addresses",
            "Targeted usernames",
            "Attack start/end time",
            "Number of attempts",
            "Compromised accounts",
            "Services targeted (SSH, RDP, Web)"
        ]
    },
    "data-breach": {
        "name": "Data Breach",
        "severity": "CRITICAL",
        "phases": {
            "identification": [
                "Identify what data was accessed or exfiltrated",
                "Determine the scope — number of records affected",
                "Identify the access vector used",
                "Establish timeline of the breach",
                "Preserve all relevant logs and evidence"
            ],
            "containment": [
                "Revoke compromised credentials immediately",
                "Block exfiltration channels (IP, domain, email)",
                "Isolate affected systems",
                "Enable enhanced monitoring on all systems",
                "Notify legal/compliance team immediately"
            ],
            "eradication": [
                "Close the vulnerability that enabled the breach",
                "Remove attacker persistence/backdoors",
                "Rotate all potentially exposed credentials",
                "Scan for additional compromised systems",
                "Conduct full audit of access logs"
            ],
            "recovery": [
                "Restore systems to secure state",
                "Implement additional access controls",
                "Notify affected individuals per legal requirement",
                "Report to relevant regulatory bodies (GDPR, HIPAA etc.)",
                "Engage PR/communications team if public disclosure needed"
            ],
            "lessons_learned": [
                "Implement data classification and DLP",
                "Review and minimize data retention",
                "Conduct third-party penetration test",
                "Update incident response plan",
                "Provide breach notification training"
            ]
        },
        "ioc_checklist": [
            "Compromised user accounts",
            "Attacker IP addresses",
            "Exfiltration destination",
            "Data types accessed",
            "Volume of data exfiltrated",
            "Entry point/vulnerability",
            "Duration of unauthorized access"
        ]
    }
}


class IncidentResponse:
    def __init__(self):
        self.incident_id = f"INC-{datetime.now().strftime('%Y%m%d-%H%M%S')}"

    def run(self, args):
        console.print("\n[bold cyan]🚨 INCIDENT RESPONSE MODULE[/bold cyan]\n")
        console.print(f"[bold]Incident ID:[/bold] [yellow]{self.incident_id}[/yellow]\n")

        if not args.type:
            console.print("[yellow]No incident type specified — showing all playbooks[/yellow]\n")
            self._list_playbooks()
            return

        playbook = IR_PLAYBOOKS.get(args.type)
        if not playbook:
            console.print(f"[red]Unknown incident type: {args.type}[/red]")
            return

        self._display_playbook(playbook)

        if args.generate_report:
            report_path = f"reports/{self.incident_id}.json"
            self._generate_report(playbook, report_path)

    def _list_playbooks(self):
        table = Table(title="📋 Available IR Playbooks", border_style="cyan")
        table.add_column("Incident Type", style="bold cyan")
        table.add_column("Name")
        table.add_column("Severity", style="bold")
        table.add_column("Phases")

        severity_colors = {"CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow"}
        
        for key, pb in IR_PLAYBOOKS.items():
            color = severity_colors.get(pb["severity"], "white")
            table.add_row(
                key,
                pb["name"],
                f"[{color}]{pb['severity']}[/{color}]",
                str(len(pb["phases"]))
            )

        console.print(table)
        console.print(f"\n[dim]Use: python soc_toolkit.py incident -t <type>[/dim]")

    def _display_playbook(self, playbook):
        severity_colors = {"CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow"}
        color = severity_colors.get(playbook["severity"], "white")

        console.print(Panel(
            f"[bold]Incident:[/bold] {playbook['name']}\n"
            f"[bold]Severity:[/bold] [{color}]{playbook['severity']}[/{color}]\n"
            f"[bold]ID:[/bold] {self.incident_id}",
            title="🚨 Incident Details",
            border_style=color
        ))

        phase_icons = {
            "identification": "🔍",
            "containment": "🔒",
            "eradication": "🧹",
            "recovery": "♻️",
            "lessons_learned": "📚"
        }

        for phase, steps in playbook["phases"].items():
            tree = Tree(f"{phase_icons.get(phase, '•')} [bold cyan]{phase.replace('_', ' ').upper()}[/bold cyan]")
            for i, step in enumerate(steps, 1):
                tree.add(f"[dim]{i}.[/dim] {step}")
            console.print(tree)
            console.print()

        # IOC Checklist
        ioc_table = Table(title="📋 IOC Collection Checklist", border_style="yellow")
        ioc_table.add_column("#")
        ioc_table.add_column("IOC Type", style="bold")
        ioc_table.add_column("Collected?")
        
        for i, ioc in enumerate(playbook["ioc_checklist"], 1):
            ioc_table.add_row(str(i), ioc, "[ ]")
        
        console.print(ioc_table)

    def _generate_report(self, playbook, path):
        import os
        os.makedirs("reports", exist_ok=True)
        report = {
            "incident_id": self.incident_id,
            "timestamp": datetime.now().isoformat(),
            "incident_type": playbook["name"],
            "severity": playbook["severity"],
            "analyst": "SOC Analyst",
            "status": "In Progress",
            "phases": playbook["phases"],
            "ioc_checklist": playbook["ioc_checklist"],
            "notes": ""
        }
        with open(path, "w") as f:
            json.dump(report, f, indent=2)
        console.print(f"\n[green]✅ IR Report generated: {path}[/green]")

    def get_playbooks(self):
        """For web dashboard."""
        return IR_PLAYBOOKS

    def get_playbook(self, incident_type):
        """For web dashboard."""
        return IR_PLAYBOOKS.get(incident_type)
