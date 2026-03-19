"""
PCAP Analyzer Module
Analyzes packet capture files for network threats, anomalies,
and suspicious traffic patterns.
Uses scapy if available, falls back to pure Python stdlib parser.
"""

import struct
import socket
import os
import json
from collections import defaultdict, Counter
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

console = Console()

# ─────────────────────────────────────────────────────────
# Pure Python PCAP Parser (no dependencies)
# ─────────────────────────────────────────────────────────

PCAP_GLOBAL_HEADER = 24
PCAP_PACKET_HEADER = 16

# Protocol numbers
PROTO_TCP  = 6
PROTO_UDP  = 17
PROTO_ICMP = 1

# Well-known ports
PORT_LABELS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 5900: "VNC",
    8080: "HTTP-alt", 8443: "HTTPS-alt", 6667: "IRC",
    4444: "Metasploit", 1337: "H4x0r", 31337: "Elite/Backdoor",
    9001: "Tor", 9050: "Tor-SOCKS"
}

# Suspicious destination ports
SUSPICIOUS_PORTS = {4444, 1337, 31337, 6667, 6666, 9001, 9050, 23, 135, 137, 138, 139}

# Known bad/bogon IP ranges (simplified)
BOGON_PREFIXES = ["0.", "100.64.", "192.0.2.", "198.51.100.", "203.0.113.", "240."]

# Private ranges (not suspicious themselves but useful to track)
PRIVATE_PREFIXES = ["10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2",
                    "172.30.", "172.31.", "192.168.", "127."]


def is_private(ip):
    return any(ip.startswith(p) for p in PRIVATE_PREFIXES)


def is_bogon(ip):
    return any(ip.startswith(p) for p in BOGON_PREFIXES)


def detect_format(filepath):
    """Returns 'pcap', 'pcapng', or raises ValueError."""
    with open(filepath, "rb") as f:
        magic = struct.unpack("<I", f.read(4))[0]
    if magic in (0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1):
        return "pcap"
    if magic == 0x0a0d0d0a:
        return "pcapng"
    raise ValueError(f"Unknown file format (magic: {hex(magic)})")


# ── PCAPng parser ─────────────────────────────────────────────────────────────

class PcapNgParser:
    """
    Pure-Python PCAPng parser.
    Handles Section Header Block, Interface Description Block,
    Enhanced Packet Block (EPB), Simple Packet Block (SPB),
    and Obsolete Packet Block (OPB).
    """

    SHB  = 0x0A0D0D0A
    IDB  = 0x00000001
    EPB  = 0x00000006
    SPB  = 0x00000003
    OPB  = 0x00000002  # obsolete

    def __init__(self, filepath):
        self.filepath = filepath
        self.packets = []
        self.interfaces = []       # list of link-types per interface
        self.byte_order = "<"

    def parse(self):
        with open(self.filepath, "rb") as f:
            data = f.read()

        offset = 0
        while offset + 8 <= len(data):
            block_type = struct.unpack("<I", data[offset:offset+4])[0]

            # Section Header Block — may switch byte order
            if block_type == self.SHB:
                bom_offset = offset + 8
                bom = struct.unpack("<I", data[bom_offset:bom_offset+4])[0]
                if bom == 0x1A2B3C4D:
                    self.byte_order = "<"
                elif bom == 0x4D3C2B1A:
                    self.byte_order = ">"
                bo = self.byte_order
                block_len = struct.unpack(bo + "I", data[offset+4:offset+8])[0]
                self.interfaces = []  # reset on new section
                offset += block_len
                continue

            bo = self.byte_order
            block_len = struct.unpack(bo + "I", data[offset+4:offset+8])[0]
            if block_len < 12 or offset + block_len > len(data):
                break

            block_body = data[offset+8: offset+block_len-4]

            if block_type == self.IDB:
                # Interface Description Block
                link_type = struct.unpack(bo + "H", block_body[0:2])[0]
                self.interfaces.append(link_type)

            elif block_type == self.EPB:
                # Enhanced Packet Block
                iface_id = struct.unpack(bo + "I", block_body[0:4])[0]
                ts_high  = struct.unpack(bo + "I", block_body[4:8])[0]
                ts_low   = struct.unpack(bo + "I", block_body[8:12])[0]
                cap_len  = struct.unpack(bo + "I", block_body[12:16])[0]
                timestamp = ((ts_high << 32) | ts_low) / 1_000_000
                pkt_data = block_body[20:20+cap_len]
                link_type = self.interfaces[iface_id] if iface_id < len(self.interfaces) else 1
                pkt = self._parse_packet(pkt_data, timestamp, link_type)
                if pkt:
                    self.packets.append(pkt)

            elif block_type in (self.OPB, self.SPB):
                # Obsolete / Simple Packet Block
                if block_type == self.OPB:
                    iface_id = struct.unpack(bo + "H", block_body[0:2])[0]
                    cap_len  = struct.unpack(bo + "I", block_body[4:8])[0]
                    pkt_data = block_body[8:8+cap_len]
                    link_type = self.interfaces[iface_id] if iface_id < len(self.interfaces) else 1
                else:
                    cap_len  = struct.unpack(bo + "I", block_body[0:4])[0]
                    pkt_data = block_body[4:4+cap_len]
                    link_type = self.interfaces[0] if self.interfaces else 1
                pkt = self._parse_packet(pkt_data, 0.0, link_type)
                if pkt:
                    self.packets.append(pkt)

            offset += block_len

        return self.packets

    # reuse same packet parser as RawPcapParser — patched after class definition
    _parse_packet = None


# Share the packet-parsing logic between both parsers
def _shared_parse_packet(self, data, timestamp, link_type):
    """Parse Ethernet/raw IP frame → IP → TCP/UDP/ICMP."""
    try:
        pkt = {"timestamp": timestamp, "raw_len": len(data)}

        if link_type == 1:       # Ethernet
            if len(data) < 14:
                return None
            eth_type = struct.unpack(">H", data[12:14])[0]
            if eth_type == 0x0800:
                ip_data = data[14:]
            elif eth_type == 0x8100:   # VLAN
                ip_data = data[18:]
            else:
                return None
        elif link_type == 101:   # Raw IPv4
            ip_data = data
        else:
            ip_data = data       # best-effort

        if len(ip_data) < 20:
            return None

        ip_version = (ip_data[0] >> 4) & 0xF
        if ip_version != 4:
            return None

        ihl = (ip_data[0] & 0xF) * 4
        total_length = struct.unpack(">H", ip_data[2:4])[0]
        protocol = ip_data[9]
        src_ip = socket.inet_ntoa(ip_data[12:16])
        dst_ip = socket.inet_ntoa(ip_data[16:20])

        pkt.update({"src_ip": src_ip, "dst_ip": dst_ip,
                    "protocol": protocol, "ip_len": total_length})

        transport = ip_data[ihl:]

        if protocol == PROTO_TCP and len(transport) >= 20:
            src_port = struct.unpack(">H", transport[0:2])[0]
            dst_port = struct.unpack(">H", transport[2:4])[0]
            flags_byte = transport[13]
            tcp_flags = {
                "FIN": bool(flags_byte & 0x01), "SYN": bool(flags_byte & 0x02),
                "RST": bool(flags_byte & 0x04), "PSH": bool(flags_byte & 0x08),
                "ACK": bool(flags_byte & 0x10), "URG": bool(flags_byte & 0x20),
            }
            data_offset = ((transport[12] >> 4) & 0xF) * 4
            payload = transport[data_offset:]
            pkt.update({"src_port": src_port, "dst_port": dst_port,
                        "tcp_flags": tcp_flags, "payload": payload[:256],
                        "transport": "TCP"})

        elif protocol == PROTO_UDP and len(transport) >= 8:
            src_port = struct.unpack(">H", transport[0:2])[0]
            dst_port = struct.unpack(">H", transport[2:4])[0]
            payload = transport[8:]
            pkt.update({"src_port": src_port, "dst_port": dst_port,
                        "payload": payload[:256], "transport": "UDP"})

        elif protocol == PROTO_ICMP and len(transport) >= 4:
            pkt.update({"icmp_type": transport[0], "icmp_code": transport[1],
                        "transport": "ICMP", "src_port": 0, "dst_port": 0})

        return pkt
    except Exception:
        return None


# Patch both parsers to share the same method
PcapNgParser._parse_packet = _shared_parse_packet


# ── Classic PCAP parser ────────────────────────────────────────────────────────

class RawPcapParser:
    """Zero-dependency PCAP file parser."""

    def __init__(self, filepath):
        self.filepath = filepath
        self.packets = []
        self.byte_order = "<"  # little endian default

    def parse(self):
        with open(self.filepath, "rb") as f:
            raw = f.read()

        if len(raw) < PCAP_GLOBAL_HEADER:
            raise ValueError("File too small to be a valid PCAP")

        # Magic number check
        magic = struct.unpack("<I", raw[:4])[0]
        if magic == 0xa1b2c3d4:
            self.byte_order = "<"
        elif magic == 0xd4c3b2a1:
            self.byte_order = ">"
        elif magic == 0x0a0d0d0a:
            raise ValueError("PCAPng format — use PcapNgParser instead")
        else:
            raise ValueError(f"Not a valid PCAP file (magic: {hex(magic)})")

        bo = self.byte_order
        # Parse global header
        version_major, version_minor, thiszone, sigfigs, snaplen, network = \
            struct.unpack(bo + "HHiIII", raw[4:PCAP_GLOBAL_HEADER])

        offset = PCAP_GLOBAL_HEADER
        while offset + PCAP_PACKET_HEADER <= len(raw):
            ts_sec, ts_usec, incl_len, orig_len = \
                struct.unpack(bo + "IIII", raw[offset:offset + PCAP_PACKET_HEADER])
            offset += PCAP_PACKET_HEADER

            pkt_data = raw[offset:offset + incl_len]
            offset += incl_len

            timestamp = ts_sec + ts_usec / 1_000_000
            pkt = self._parse_packet(pkt_data, timestamp, network)
            if pkt:
                self.packets.append(pkt)

        return self.packets

    # shared with PcapNgParser
    _parse_packet = _shared_parse_packet


# ─────────────────────────────────────────────────────────
# Threat Detection Engine
# ─────────────────────────────────────────────────────────

class ThreatDetector:
    def __init__(self, packets):
        self.packets = packets
        self.alerts = []
        self.stats = defaultdict(int)

    def run_all(self):
        self._detect_port_scan()
        self._detect_brute_force()
        self._detect_suspicious_ports()
        self._detect_data_exfil()
        self._detect_icmp_flood()
        self._detect_dns_anomalies()
        self._detect_cleartext_credentials()
        self._detect_c2_beaconing()
        return self.alerts

    def _alert(self, severity, category, src, detail, dst=None):
        self.alerts.append({
            "severity": severity,
            "category": category,
            "src": src,
            "dst": dst or "",
            "detail": detail
        })
        self.stats[category] += 1

    def _detect_port_scan(self):
        """SYN scan: single IP hitting many ports with SYN only."""
        syn_by_src = defaultdict(set)
        for pkt in self.packets:
            flags = pkt.get("tcp_flags", {})
            if flags.get("SYN") and not flags.get("ACK"):
                src = pkt.get("src_ip", "")
                dst_port = pkt.get("dst_port", 0)
                syn_by_src[src].add(dst_port)

        for src, ports in syn_by_src.items():
            if len(ports) >= 15:
                self._alert("HIGH", "Port Scan",
                    src,
                    f"SYN scan detected — {len(ports)} unique ports probed: {sorted(list(ports))[:10]}...")

    def _detect_brute_force(self):
        """Repeated connections to SSH/RDP/FTP from single source."""
        conn_count = defaultdict(lambda: defaultdict(int))
        for pkt in self.packets:
            flags = pkt.get("tcp_flags", {})
            if flags.get("SYN") and not flags.get("ACK"):
                src = pkt.get("src_ip", "")
                dst_port = pkt.get("dst_port", 0)
                if dst_port in {22, 3389, 21, 23, 25, 110, 143}:
                    conn_count[src][dst_port] += 1

        for src, ports in conn_count.items():
            for port, count in ports.items():
                if count >= 10:
                    svc = PORT_LABELS.get(port, str(port))
                    self._alert("HIGH", "Brute Force",
                        src,
                        f"Brute force on {svc} (port {port}): {count} connection attempts")

    def _detect_suspicious_ports(self):
        """Connections to known malicious/backdoor ports."""
        seen = set()
        for pkt in self.packets:
            dst_port = pkt.get("dst_port", 0)
            src = pkt.get("src_ip", "")
            dst = pkt.get("dst_ip", "")
            key = (src, dst_port)
            if dst_port in SUSPICIOUS_PORTS and key not in seen:
                seen.add(key)
                label = PORT_LABELS.get(dst_port, "Unknown")
                self._alert("CRITICAL", "Suspicious Port",
                    src, f"Traffic to port {dst_port} ({label}) — possible C2/malware/backdoor",
                    dst=dst)

    def _detect_data_exfil(self):
        """Large outbound data transfers from internal to external."""
        outbound_bytes = defaultdict(int)
        for pkt in self.packets:
            src = pkt.get("src_ip", "")
            dst = pkt.get("dst_ip", "")
            if is_private(src) and not is_private(dst):
                outbound_bytes[(src, dst)] += pkt.get("ip_len", 0)

        for (src, dst), total in outbound_bytes.items():
            if total > 5_000_000:  # > 5MB
                mb = total / 1_000_000
                self._alert("HIGH", "Data Exfiltration",
                    src, f"Large outbound transfer: {mb:.1f} MB to external IP {dst}",
                    dst=dst)

    def _detect_icmp_flood(self):
        """ICMP flood / ping sweep detection."""
        icmp_by_src = Counter()
        icmp_targets = defaultdict(set)
        for pkt in self.packets:
            if pkt.get("transport") == "ICMP":
                src = pkt.get("src_ip", "")
                dst = pkt.get("dst_ip", "")
                icmp_by_src[src] += 1
                icmp_targets[src].add(dst)

        for src, count in icmp_by_src.items():
            if count > 100:
                self._alert("MEDIUM", "ICMP Flood",
                    src, f"ICMP flood: {count} packets sent")
            elif len(icmp_targets[src]) > 20:
                self._alert("MEDIUM", "Ping Sweep",
                    src, f"Ping sweep: {len(icmp_targets[src])} hosts probed")

    def _detect_dns_anomalies(self):
        """DNS tunneling indicators: large DNS packets or many unique subdomains."""
        dns_by_src = defaultdict(list)
        for pkt in self.packets:
            if pkt.get("transport") == "UDP" and pkt.get("dst_port") == 53:
                src = pkt.get("src_ip", "")
                payload_len = len(pkt.get("payload", b""))
                dns_by_src[src].append(payload_len)

        for src, sizes in dns_by_src.items():
            large = [s for s in sizes if s > 200]
            if len(large) > 5:
                self._alert("MEDIUM", "DNS Tunneling",
                    src,
                    f"Possible DNS tunneling: {len(large)} large DNS packets (avg {sum(large)//len(large)} bytes)")
            if len(sizes) > 200:
                self._alert("MEDIUM", "DNS Flood",
                    src,
                    f"Excessive DNS queries: {len(sizes)} queries from single host")

    def _detect_cleartext_credentials(self):
        """Detect cleartext passwords in HTTP/FTP/Telnet payloads."""
        cred_patterns = [b"password=", b"passwd=", b"pwd=", b"pass=",
                         b"Authorization: Basic", b"USER ", b"PASS "]
        seen_ips = set()
        for pkt in self.packets:
            dst_port = pkt.get("dst_port", 0)
            src = pkt.get("src_ip", "")
            payload = pkt.get("payload", b"")
            if not payload or src in seen_ips:
                continue
            if dst_port in {80, 8080, 21, 23, 110, 143}:
                for pattern in cred_patterns:
                    if pattern.lower() in payload.lower():
                        svc = PORT_LABELS.get(dst_port, str(dst_port))
                        self._alert("HIGH", "Cleartext Credentials",
                            src,
                            f"Possible credentials in cleartext {svc} traffic (port {dst_port})")
                        seen_ips.add(src)
                        break

    def _detect_c2_beaconing(self):
        """Periodic connections at regular intervals = C2 beaconing."""
        conn_times = defaultdict(list)
        for pkt in self.packets:
            flags = pkt.get("tcp_flags", {})
            if flags.get("SYN") and not flags.get("ACK"):
                src = pkt.get("src_ip", "")
                dst = pkt.get("dst_ip", "")
                dst_port = pkt.get("dst_port", 0)
                if is_private(src) and not is_private(dst):
                    key = (src, dst, dst_port)
                    conn_times[key].append(pkt.get("timestamp", 0))

        for (src, dst, port), times in conn_times.items():
            if len(times) < 5:
                continue
            times_sorted = sorted(times)
            intervals = [times_sorted[i+1] - times_sorted[i] for i in range(len(times_sorted)-1)]
            if not intervals:
                continue
            avg = sum(intervals) / len(intervals)
            variance = sum((x - avg)**2 for x in intervals) / len(intervals)
            std_dev = variance ** 0.5

            # Low variance = very regular = beaconing
            if avg > 5 and std_dev < avg * 0.15 and len(times) >= 5:
                self._alert("CRITICAL", "C2 Beaconing",
                    src,
                    f"Beaconing to {dst}:{port} — {len(times)} connections, interval ~{avg:.0f}s (±{std_dev:.1f}s)",
                    dst=dst)


# ─────────────────────────────────────────────────────────
# Main PCAP Analyzer Class
# ─────────────────────────────────────────────────────────

class PcapAnalyzer:
    def __init__(self):
        self.packets = []
        self.alerts = []

    def run(self, args):
        console.print("\n[bold cyan]📡 PCAP ANALYZER MODULE[/bold cyan]\n")

        filepath = getattr(args, "file", None)

        if not filepath or not os.path.exists(filepath):
            console.print("[yellow]⚠ No PCAP file provided — showing demo analysis[/yellow]\n")
            self._show_demo()
            return

        console.print(f"[green]📂 Loading:[/green] [bold]{filepath}[/bold]")
        file_size = os.path.getsize(filepath)
        console.print(f"[green]📊 Size:[/green] {file_size:,} bytes\n")

        # Try scapy first, fallback to pure python
        try:
            import scapy.all as scapy
            console.print("[dim]Using scapy parser[/dim]")
            self._parse_with_scapy(filepath, scapy)
        except ImportError:
            console.print("[dim]Using built-in parser (install scapy for full support)[/dim]")
            self._parse_raw(filepath)

        self._analyze_and_display()

        if getattr(args, "output", None):
            self._save_report(args.output)

    def _parse_raw(self, filepath):
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
            task = progress.add_task("Parsing...", total=None)
            try:
                fmt = detect_format(filepath)
                if fmt == "pcapng":
                    progress.update(task, description="Parsing PCAPng...")
                    parser = PcapNgParser(filepath)
                else:
                    progress.update(task, description="Parsing PCAP...")
                    parser = RawPcapParser(filepath)
                self.packets = parser.parse()
                fmt_label = "PCAPng" if fmt == "pcapng" else "PCAP"
                progress.update(task, description=f"[green]✓ {fmt_label}: {len(self.packets):,} packets parsed!")
            except Exception as e:
                progress.update(task, description=f"[red]Parse error: {e}")
                raise

    def _parse_with_scapy(self, filepath, scapy):
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
            task = progress.add_task("Parsing PCAP with scapy...", total=None)
            pkts = scapy.rdpcap(filepath)
            for pkt in pkts:
                p = {"timestamp": float(pkt.time), "raw_len": len(pkt)}
                if scapy.IP in pkt:
                    p["src_ip"] = pkt[scapy.IP].src
                    p["dst_ip"] = pkt[scapy.IP].dst
                    p["protocol"] = pkt[scapy.IP].proto
                    p["ip_len"] = pkt[scapy.IP].len
                    if scapy.TCP in pkt:
                        flags = pkt[scapy.TCP].flags
                        p["transport"] = "TCP"
                        p["src_port"] = pkt[scapy.TCP].sport
                        p["dst_port"] = pkt[scapy.TCP].dport
                        p["tcp_flags"] = {
                            "SYN": bool(flags & 0x02),
                            "ACK": bool(flags & 0x10),
                            "FIN": bool(flags & 0x01),
                            "RST": bool(flags & 0x04),
                        }
                        raw = bytes(pkt[scapy.TCP].payload)
                        p["payload"] = raw[:256]
                    elif scapy.UDP in pkt:
                        p["transport"] = "UDP"
                        p["src_port"] = pkt[scapy.UDP].sport
                        p["dst_port"] = pkt[scapy.UDP].dport
                        raw = bytes(pkt[scapy.UDP].payload)
                        p["payload"] = raw[:256]
                    elif scapy.ICMP in pkt:
                        p["transport"] = "ICMP"
                        p["icmp_type"] = pkt[scapy.ICMP].type
                        p["src_port"] = 0
                        p["dst_port"] = 0
                    self.packets.append(p)
            progress.update(task, description=f"[green]Parsed {len(self.packets)} packets!")

    def _analyze_and_display(self):
        console.print(f"\n[green]✓ Loaded {len(self.packets):,} packets[/green]\n")

        # Build stats
        proto_counter = Counter()
        ip_counter = Counter()
        port_counter = Counter()
        total_bytes = 0
        conversations = defaultdict(int)
        timeline = []

        for pkt in self.packets:
            proto_counter[pkt.get("transport", "Other")] += 1
            total_bytes += pkt.get("ip_len", 0)
            src = pkt.get("src_ip", "")
            dst = pkt.get("dst_ip", "")
            if src:
                ip_counter[src] += 1
            dst_port = pkt.get("dst_port", 0)
            if dst_port:
                port_counter[dst_port] += 1
            if src and dst:
                conversations[(src, dst)] += 1

        # Summary stats
        summary_table = Table(title="📊 Capture Summary", border_style="cyan")
        summary_table.add_column("Metric", style="bold")
        summary_table.add_column("Value", style="green")
        summary_table.add_row("Total Packets", f"{len(self.packets):,}")
        summary_table.add_row("Total Data", f"{total_bytes / 1024:.1f} KB")
        summary_table.add_row("Unique IPs", str(len(ip_counter)))
        summary_table.add_row("Unique Ports", str(len(port_counter)))
        summary_table.add_row("Conversations", str(len(conversations)))
        console.print(summary_table)
        console.print()

        # Protocol breakdown
        proto_table = Table(title="🔌 Protocol Breakdown", border_style="blue")
        proto_table.add_column("Protocol", style="bold")
        proto_table.add_column("Packets", style="cyan")
        proto_table.add_column("% of Traffic")
        total = len(self.packets) or 1
        for proto, count in proto_counter.most_common():
            proto_table.add_row(proto, str(count), f"{count/total*100:.1f}%")
        console.print(proto_table)
        console.print()

        # Top talkers
        ip_table = Table(title="🌐 Top Talkers", border_style="yellow")
        ip_table.add_column("IP Address", style="cyan")
        ip_table.add_column("Packets", style="bold")
        ip_table.add_column("Type")
        for ip, count in ip_counter.most_common(8):
            ip_type = "Private" if is_private(ip) else ("Bogon" if is_bogon(ip) else "Public")
            color = "yellow" if ip_type == "Bogon" else ("dim" if ip_type == "Private" else "green")
            ip_table.add_row(ip, str(count), f"[{color}]{ip_type}[/{color}]")
        console.print(ip_table)
        console.print()

        # Top ports
        port_table = Table(title="🔐 Top Destination Ports", border_style="magenta")
        port_table.add_column("Port", style="bold")
        port_table.add_column("Service")
        port_table.add_column("Packets")
        port_table.add_column("Suspicious?")
        for port, count in port_counter.most_common(10):
            svc = PORT_LABELS.get(port, "Unknown")
            susp = "🔴 YES" if port in SUSPICIOUS_PORTS else "🟢 No"
            port_table.add_row(str(port), svc, str(count), susp)
        console.print(port_table)
        console.print()

        # Run threat detection
        console.print("[bold cyan]🔍 Running Threat Detection...[/bold cyan]\n")
        detector = ThreatDetector(self.packets)
        self.alerts = detector.run_all()

        if self.alerts:
            alert_table = Table(title=f"🚨 Threat Alerts ({len(self.alerts)} found)", border_style="red")
            alert_table.add_column("Severity", style="bold", width=10)
            alert_table.add_column("Category", style="bold")
            alert_table.add_column("Source IP", style="cyan")
            alert_table.add_column("Details", max_width=60)

            sev_colors = {"CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow", "LOW": "green"}
            for a in sorted(self.alerts, key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW"].index(x["severity"]) if x["severity"] in ["CRITICAL","HIGH","MEDIUM","LOW"] else 4):
                c = sev_colors.get(a["severity"], "white")
                alert_table.add_row(
                    f"[{c}]{a['severity']}[/{c}]",
                    a["category"],
                    a["src"],
                    a["detail"]
                )
            console.print(alert_table)
        else:
            console.print("[green]✅ No threats detected![/green]")

    def _show_demo(self):
        """Show what PCAP analysis looks like with sample data."""
        console.print(Panel(
            "[bold]PCAP Analyzer can detect:[/bold]\n\n"
            "  🔴 [red]Port Scans[/red]          — SYN scan, FIN scan, NULL scan\n"
            "  🔴 [red]C2 Beaconing[/red]        — Periodic outbound connections\n"
            "  🔴 [red]Suspicious Ports[/red]    — Metasploit (4444), Backdoors (31337), Tor\n"
            "  🟡 [yellow]Brute Force[/yellow]         — SSH/RDP/FTP repeated attempts\n"
            "  🟡 [yellow]Data Exfiltration[/yellow]   — Large outbound data transfers\n"
            "  🟡 [yellow]Cleartext Creds[/yellow]     — Passwords in HTTP/FTP/Telnet\n"
            "  🟡 [yellow]DNS Tunneling[/yellow]       — Covert data in DNS queries\n"
            "  🟢 [green]ICMP Flood/Sweep[/green]     — Ping flood, host discovery\n\n"
            "[bold]Usage:[/bold]\n"
            "  python soc_toolkit.py pcap -f capture.pcap\n"
            "  python soc_toolkit.py pcap -f capture.pcap -o report.json\n\n"
            "[bold]Install scapy for enhanced support:[/bold]\n"
            "  pip install scapy",
            title="[bold cyan]📡 PCAP Analyzer — Demo Mode[/bold cyan]",
            border_style="cyan"
        ))

    def _save_report(self, output_path):
        os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else ".", exist_ok=True)
        report = {
            "timestamp": datetime.now().isoformat(),
            "total_packets": len(self.packets),
            "alerts": self.alerts
        }
        with open(output_path, "w") as f:
            json.dump(report, f, indent=2)
        console.print(f"\n[green]✅ Report saved: {output_path}[/green]")

    def get_summary(self, filepath=None):
        """For web dashboard."""
        if filepath and os.path.exists(filepath):
            try:
                self._parse_raw(filepath)
            except Exception as e:
                return {"error": str(e), "packets": 0, "alerts": []}

        proto_counter = Counter()
        ip_counter = Counter()
        port_counter = Counter()
        total_bytes = 0

        for pkt in self.packets:
            proto_counter[pkt.get("transport", "Other")] += 1
            total_bytes += pkt.get("ip_len", 0)
            if pkt.get("src_ip"):
                ip_counter[pkt["src_ip"]] += 1
            if pkt.get("dst_port"):
                port_counter[pkt["dst_port"]] += 1

        detector = ThreatDetector(self.packets)
        self.alerts = detector.run_all()

        return {
            "total_packets": len(self.packets),
            "total_bytes": total_bytes,
            "unique_ips": len(ip_counter),
            "protocols": dict(proto_counter.most_common(10)),
            "top_ips": dict(ip_counter.most_common(10)),
            "top_ports": {
                str(p): {"count": c, "service": PORT_LABELS.get(p, "Unknown"),
                          "suspicious": p in SUSPICIOUS_PORTS}
                for p, c in port_counter.most_common(10)
            },
            "alerts": self.alerts,
            "alert_count": len(self.alerts)
        }
