#!/bin/bash
# SOC Toolkit - Bash Automation Scripts
# Quick-run helpers for common SOC tasks

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

TOOLKIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

banner() {
  echo -e "${CYAN}"
  echo "  ╔══════════════════════════════════╗"
  echo "  ║   SOC TOOLKIT — BASH SCRIPTS     ║"
  echo "  ╚══════════════════════════════════╝"
  echo -e "${NC}"
}

# ─────────────────────────────────────
# 1. Quick Log Scan
# ─────────────────────────────────────
scan_logs() {
  local logfile="${1:-}"
  echo -e "${BOLD}${CYAN}[*] Quick Log Scanner${NC}"
  echo "─────────────────────────────────────"

  if [[ -z "$logfile" ]]; then
    echo -e "${YELLOW}[!] Usage: $0 scan-logs <logfile>${NC}"
    return 1
  fi

  if [[ ! -f "$logfile" ]]; then
    echo -e "${RED}[✗] File not found: $logfile${NC}"
    return 1
  fi

  echo -e "${GREEN}[+] Scanning: $logfile${NC}"
  echo ""

  # SQL Injection
  local sqli=$(grep -iE "(union select|select \*|drop table|or 1=1|xp_cmdshell)" "$logfile" 2>/dev/null | wc -l)
  [[ $sqli -gt 0 ]] && echo -e "${RED}[!] SQL Injection attempts: $sqli${NC}"

  # Path Traversal
  local traversal=$(grep -iE "(\.\./|/etc/passwd|/etc/shadow|boot\.ini)" "$logfile" 2>/dev/null | wc -l)
  [[ $traversal -gt 0 ]] && echo -e "${RED}[!] Path Traversal attempts: $traversal${NC}"

  # XSS
  local xss=$(grep -iE "(<script|javascript:|onerror=)" "$logfile" 2>/dev/null | wc -l)
  [[ $xss -gt 0 ]] && echo -e "${YELLOW}[!] XSS attempts: $xss${NC}"

  # Brute Force (SSH)
  local brute=$(grep -iE "(failed password|authentication failure)" "$logfile" 2>/dev/null | wc -l)
  [[ $brute -gt 0 ]] && echo -e "${YELLOW}[!] Brute force attempts: $brute${NC}"

  # Scanners
  local scanners=$(grep -iE "(nmap|nikto|sqlmap|masscan|burpsuite)" "$logfile" 2>/dev/null | wc -l)
  [[ $scanners -gt 0 ]] && echo -e "${YELLOW}[!] Scanner signatures detected: $scanners${NC}"

  echo ""
  echo -e "${CYAN}[*] Top 10 requesting IPs:${NC}"
  grep -oE "\b([0-9]{1,3}\.){3}[0-9]{1,3}\b" "$logfile" 2>/dev/null | \
    sort | uniq -c | sort -rn | head -10 | \
    awk '{printf "    %5s requests — %s\n", $1, $2}'

  echo ""
  echo -e "${GREEN}[✓] Scan complete${NC}"
}

# ─────────────────────────────────────
# 2. Extract IOCs from text
# ─────────────────────────────────────
extract_iocs() {
  local input="${1:-}"
  echo -e "${BOLD}${CYAN}[*] IOC Extractor${NC}"
  echo "─────────────────────────────────────"

  if [[ -z "$input" ]]; then
    echo -e "${YELLOW}Usage: $0 extract-iocs <file_or_text>${NC}"
    return 1
  fi

  local content=""
  if [[ -f "$input" ]]; then
    content=$(cat "$input")
  else
    content="$input"
  fi

  echo -e "${GREEN}[+] Extracting IOCs...${NC}\n"

  # IP Addresses
  echo -e "${CYAN}[IPs]${NC}"
  echo "$content" | grep -oE "\b([0-9]{1,3}\.){3}[0-9]{1,3}\b" | \
    grep -vE "^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.)" | \
    sort -u | head -20 | while read ip; do echo "  $ip"; done
  echo ""

  # Domains
  echo -e "${CYAN}[Domains]${NC}"
  echo "$content" | grep -oE "[a-zA-Z0-9][a-zA-Z0-9\-]{1,61}[a-zA-Z0-9]\.[a-zA-Z]{2,}" | \
    grep -vE "\.(png|jpg|gif|css|js|html?)$" | sort -u | head -20 | \
    while read d; do echo "  $d"; done
  echo ""

  # URLs
  echo -e "${CYAN}[URLs]${NC}"
  echo "$content" | grep -oE "https?://[^\s<>\"']+" | sort -u | head -10 | \
    while read u; do echo "  $u"; done
  echo ""

  # Hashes
  echo -e "${CYAN}[Hashes]${NC}"
  echo "$content" | grep -oE "\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b" | \
    sort -u | while read h; do
      len=${#h}
      [[ $len -eq 32 ]] && type="MD5" || { [[ $len -eq 40 ]] && type="SHA1" || type="SHA256"; }
      echo "  [$type] $h"
    done
  echo ""

  echo -e "${GREEN}[✓] IOC extraction complete${NC}"
}

# ─────────────────────────────────────
# 3. System Triage (Linux)
# ─────────────────────────────────────
system_triage() {
  echo -e "${BOLD}${CYAN}[*] System Triage — $(hostname)${NC}"
  echo "─────────────────────────────────────"
  echo -e "${YELLOW}Timestamp: $(date -u '+%Y-%m-%d %H:%M:%S UTC')${NC}\n"

  # Active connections
  echo -e "${CYAN}[+] Active Network Connections:${NC}"
  ss -tunp 2>/dev/null | head -20 || netstat -tunp 2>/dev/null | head -20
  echo ""

  # Listening ports
  echo -e "${CYAN}[+] Listening Services:${NC}"
  ss -tlnp 2>/dev/null | grep LISTEN | head -20 || true
  echo ""

  # Recent logins
  echo -e "${CYAN}[+] Recent Login Attempts:${NC}"
  last -n 10 2>/dev/null | head -10 || true
  echo ""

  # Failed logins
  echo -e "${CYAN}[+] Failed Login Attempts (last 20):${NC}"
  grep "Failed password" /var/log/auth.log 2>/dev/null | tail -20 || \
  grep "Failed password" /var/log/secure 2>/dev/null | tail -20 || \
  echo "  (auth log not accessible)"
  echo ""

  # Running processes
  echo -e "${CYAN}[+] Top Processes:${NC}"
  ps aux --sort=-%cpu 2>/dev/null | head -15 || true
  echo ""

  # Cron jobs
  echo -e "${CYAN}[+] Scheduled Tasks (crontab):${NC}"
  crontab -l 2>/dev/null || echo "  No crontab found"
  echo ""

  echo -e "${GREEN}[✓] Triage complete — Save this output as evidence!${NC}"
}

# ─────────────────────────────────────
# 4. Hash a file
# ─────────────────────────────────────
hash_file() {
  local file="${1:-}"
  if [[ -z "$file" || ! -f "$file" ]]; then
    echo -e "${YELLOW}Usage: $0 hash-file <filepath>${NC}"
    return 1
  fi

  echo -e "${CYAN}[+] File: $file${NC}"
  echo "  MD5:    $(md5sum "$file" | cut -d' ' -f1)"
  echo "  SHA1:   $(sha1sum "$file" | cut -d' ' -f1)"
  echo "  SHA256: $(sha256sum "$file" | cut -d' ' -f1)"
  echo "  Size:   $(wc -c < "$file") bytes"
}

# ─────────────────────────────────────
# 5. Launch web dashboard
# ─────────────────────────────────────
launch_web() {
  echo -e "${CYAN}[*] Launching SOC Toolkit Web Dashboard...${NC}"
  cd "$TOOLKIT_DIR"
  python3 soc_toolkit.py web "${@}"
}

# ─────────────────────────────────────
# Main dispatcher
# ─────────────────────────────────────
banner

case "${1:-help}" in
  scan-logs)     scan_logs "${2:-}" ;;
  extract-iocs)  extract_iocs "${2:-}" ;;
  triage)        system_triage ;;
  hash-file)     hash_file "${2:-}" ;;
  web)           launch_web "${@:2}" ;;
  help|*)
    echo -e "${BOLD}Available Commands:${NC}\n"
    echo -e "  ${CYAN}scan-logs${NC}     <logfile>      Scan log file for threats"
    echo -e "  ${CYAN}extract-iocs${NC}  <file/text>    Extract IPs, domains, hashes"
    echo -e "  ${CYAN}triage${NC}                       Linux system triage"
    echo -e "  ${CYAN}hash-file${NC}     <file>         Generate MD5/SHA1/SHA256"
    echo -e "  ${CYAN}web${NC}           [--port N]     Launch web dashboard"
    echo ""
    echo -e "  ${YELLOW}Example:${NC} ./scripts/soc.sh scan-logs /var/log/apache2/access.log"
    ;;
esac
