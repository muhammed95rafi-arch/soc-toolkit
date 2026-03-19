#!/usr/bin/env python3
"""
SOC Analyst Toolkit - Main Entry Point
A comprehensive security operations toolkit for threat analysis and incident response.
"""

import argparse
import sys
import os
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

console = Console()

BANNER = """
███████╗ ██████╗  ██████╗    ████████╗ ██████╗  ██████╗ ██╗     ██╗  ██╗██╗████████╗
██╔════╝██╔═══██╗██╔════╝    ╚══██╔══╝██╔═══██╗██╔═══██╗██║     ██║ ██╔╝██║╚══██╔══╝
███████╗██║   ██║██║            ██║   ██║   ██║██║   ██║██║     █████╔╝ ██║   ██║   
╚════██║██║   ██║██║            ██║   ██║   ██║██║   ██║██║     ██╔═██╗ ██║   ██║   
███████║╚██████╔╝╚██████╗       ██║   ╚██████╔╝╚██████╔╝███████╗██║  ██╗██║   ██║   
╚══════╝ ╚═════╝  ╚═════╝       ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝   ╚═╝   
                          [ SOC Analyst Toolkit v1.0 ]
"""

def main():
    parser = argparse.ArgumentParser(
        description="SOC Analyst Toolkit - Comprehensive Security Operations Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    subparsers = parser.add_subparsers(dest="module", help="Available modules")

    # Log Analyzer
    log_parser = subparsers.add_parser("logs", help="Analyze log files for threats")
    log_parser.add_argument("-f", "--file", help="Log file path")
    log_parser.add_argument("-t", "--type", choices=["apache", "windows", "syslog", "auth"], 
                            default="auto", help="Log type")
    log_parser.add_argument("-o", "--output", help="Output report path")

    # Threat Intelligence
    ti_parser = subparsers.add_parser("threat", help="Threat intelligence lookups")
    ti_parser.add_argument("-i", "--ip", help="IP address to check")
    ti_parser.add_argument("-u", "--url", help="URL to check")
    ti_parser.add_argument("--hash", help="File hash (MD5/SHA1/SHA256)")

    # Email Analyzer
    email_parser = subparsers.add_parser("email", help="Analyze suspicious emails")
    email_parser.add_argument("-f", "--file", help="Email file (.eml or .msg)")
    email_parser.add_argument("--headers", help="Raw email headers string")

    # Incident Response
    ir_parser = subparsers.add_parser("incident", help="Incident response tools")
    ir_parser.add_argument("-t", "--type", 
                           choices=["malware", "phishing", "brute-force", "data-breach"],
                           help="Incident type")
    ir_parser.add_argument("--generate-report", action="store_true", 
                           help="Generate IR report")

    # PCAP Analyzer
    pcap_parser = subparsers.add_parser("pcap", help="Analyze PCAP network capture files")
    pcap_parser.add_argument("-f", "--file", help="PCAP file path (.pcap)")
    pcap_parser.add_argument("-o", "--output", help="Output report path (JSON)")

    # Web Dashboard
    web_parser = subparsers.add_parser("web", help="Launch web dashboard")
    web_parser.add_argument("--port", type=int, default=5000, help="Port (default: 5000)")
    web_parser.add_argument("--host", default="127.0.0.1", help="Host")

    args = parser.parse_args()

    # Show banner
    console.print(f"[bold cyan]{BANNER}[/bold cyan]")

    if args.module is None:
        console.print(Panel(
            "[bold green]Available Modules:[/bold green]\n\n"
            "  [cyan]logs[/cyan]      → Log analysis & threat detection\n"
            "  [cyan]threat[/cyan]    → Threat intelligence (IP/URL/Hash)\n"
            "  [cyan]email[/cyan]     → Phishing email analyzer\n"
            "  [cyan]pcap[/cyan]      → PCAP network capture analyzer\n"
            "  [cyan]incident[/cyan]  → Incident response tools\n"
            "  [cyan]web[/cyan]       → Launch web dashboard\n\n"
            "[yellow]Usage:[/yellow] python soc_toolkit.py <module> --help",
            title="[bold red]SOC Toolkit[/bold red]",
            border_style="red"
        ))
        sys.exit(0)

    if args.module == "logs":
        from core.log_analyzer import LogAnalyzer
        analyzer = LogAnalyzer()
        analyzer.run(args)

    elif args.module == "threat":
        from core.threat_intel import ThreatIntel
        ti = ThreatIntel()
        ti.run(args)

    elif args.module == "email":
        from core.email_analyzer import EmailAnalyzer
        ea = EmailAnalyzer()
        ea.run(args)

    elif args.module == "incident":
        from core.incident_response import IncidentResponse
        ir = IncidentResponse()
        ir.run(args)

    elif args.module == "pcap":
        from core.pcap_analyzer import PcapAnalyzer
        pa = PcapAnalyzer()
        pa.run(args)

    elif args.module == "web":
        console.print(f"[green]🚀 Launching Web Dashboard on http://{args.host}:{args.port}[/green]")
        from web.app import create_app
        app = create_app()
        app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
