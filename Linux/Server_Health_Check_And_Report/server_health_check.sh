#!/usr/bin/env bash
set -uo pipefail

# Restrict report file permissions to owner-only (0600)
umask 077

HOST_NAME=$(hostname -s 2>/dev/null || hostname)
TIMEZONE_STR=$(date +"%Z" | tr -cd 'A-Za-z0-9_-')
[[ -z "$TIMEZONE_STR" ]] && TIMEZONE_STR=$(date +"%z" | tr -d '+')
TIMESTAMP=$(date +"%d-%b-%Y-%H-%M")-${TIMEZONE_STR}

OUTPUT_DIR="/tmp"
TXT_REPORT="${OUTPUT_DIR}/Server-Health-Report.${HOST_NAME}.${TIMESTAMP}.txt"
HTML_REPORT="${OUTPUT_DIR}/Server-Health-Report.${HOST_NAME}.${TIMESTAMP}.html"

SECTION_OPEN=false

html_escape() {
    sed -e 's/&/\&/g' -e 's/</\</g' -e 's/>/\>/g'
}

init_reports() {
    # Initialize Text Report
    cat <<EOF > "$TXT_REPORT"
SERVER HEALTH CHECK REPORT
Host      : ${HOST_NAME}
Generated : $(date +"%Y-%m-%d %H:%M:%S %Z (%z)")
Run As    : $(whoami) (EUID: ${EUID})
===================================================

EOF

    # Initialize HTML Report
    cat <<EOF > "$HTML_REPORT"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Server Health Report - ${HOST_NAME} (${TIMESTAMP})</title>
<style>
  :root {
    --bg: #0f172a; --card: #1e293b; --text: #e2e8f0; --muted: #94a3b8;
    --accent: #38bdf8; --border: #334155; --code-bg: #0b1120;
    --ok: #22c55e; --warn: #f59e0b; --skip: #64748b;
  }
  body { font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.5; }
  .container { max-width: 1150px; margin: 0 auto; }
  header { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 20px 24px; margin-bottom: 24px; }
  header h1 { margin: 0 0 8px 0; font-size: 1.5rem; color: var(--accent); }
  .meta { display: flex; flex-wrap: wrap; gap: 18px; font-size: 0.9rem; color: var(--muted); }
  section { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px 22px; margin-bottom: 20px; }
  section h2 { margin: 0 0 14px 0; font-size: 1.15rem; color: var(--accent); border-bottom: 1px solid var(--border); padding-bottom: 8px; }
  details { margin-bottom: 12px; border: 1px solid var(--border); border-radius: 6px; background: var(--code-bg); }
  summary { padding: 10px 14px; cursor: pointer; font-family: monospace; font-size: 0.92rem; display: flex; justify-content: space-between; align-items: center; }
  summary:hover { background: rgba(56, 189, 248, 0.08); }
  pre { margin: 0; padding: 14px; overflow-x: auto; font-size: 0.85rem; color: #f8fafc; border-top: 1px solid var(--border); }
  .badge { font-family: system-ui, sans-serif; font-size: 0.72rem; font-weight: 700; padding: 2px 8px; border-radius: 999px; text-transform: uppercase; }
  .badge-ok { background: rgba(34, 197, 94, 0.2); color: var(--ok); }
  .badge-warn { background: rgba(245, 158, 11, 0.2); color: var(--warn); }
  .badge-skip { background: rgba(100, 116, 139, 0.25); color: var(--muted); }
</style>
</head>
<body>
<div class="container">
<header>
  <h1>Linux Server Health Check Report</h1>
  <div class="meta">
    <span><strong>Host:</strong> ${HOST_NAME}</span>
    <span><strong>Generated:</strong> $(date +"%Y-%m-%d %H:%M:%S %Z (%z)")</span>
    <span><strong>Run As:</strong> $(whoami) (EUID: ${EUID})</span>
  </div>
</header>
EOF
}

print_section() {
    local title="$1"
    if [[ "$SECTION_OPEN" == true ]]; then
        echo "</section>" >> "$HTML_REPORT"
    fi

    {
        echo "==================================================="
        echo "$title"
        echo "==================================================="
        echo ""
    } >> "$TXT_REPORT"

    printf '<section>\n<h2>%s</h2>\n' "$(printf '%s' "$title" | html_escape)" >> "$HTML_REPORT"
    SECTION_OPEN=true
}

append_entry() {
    local label="$1"
    local status="$2"
    local body="$3"
    local badge_class="badge-ok"

    [[ "$status" == "WARN" ]] && badge_class="badge-warn"
    [[ "$status" == "SKIPPED" ]] && badge_class="badge-skip"

    # Append to Text Report
    {
        echo "## [${status}] ${label}"
        echo ""
        echo "$body"
        echo ""
    } >> "$TXT_REPORT"

    # Append to HTML Report
    {
        printf '<details open>\n'
        printf '  <summary><span>%s</span><span class="badge %s">%s</span></summary>\n' \
            "$(printf '%s' "$label" | html_escape)" "$badge_class" "$status"
        printf '  <pre>%s</pre>\n' "$(printf '%s' "$body" | html_escape)"
        printf '</details>\n'
    } >> "$HTML_REPORT"
}

run_cmd() {
    local label="$1"
    local cmd="$2"
    local output rc

    output=$(bash -c "$cmd" 2>&1)
    rc=$?

    if [[ $rc -eq 0 ]]; then
        [[ -z "$output" ]] && output="(Command completed with no output)"
        append_entry "$label" "OK" "$output"
    else
        [[ -z "$output" ]] && output="(Command exited with status $rc)"
        append_entry "$label" "WARN" "$output"
    fi
}

run_if_cmd_exists() {
    local label="$1"
    local bin="$2"
    local cmd="$3"

    if command -v "$bin" >/dev/null 2>&1; then
        run_cmd "$label" "$cmd"
    else
        append_entry "$label" "SKIPPED" "Command '$bin' is not installed on this host."
    fi
}

run_if_file_exists() {
    local label="$1"
    local filepath="$2"
    local cmd="$3"

    if [[ -e "$filepath" ]]; then
        if [[ -r "$filepath" ]]; then
            run_cmd "$label" "$cmd"
        else
            append_entry "$label" "SKIPPED" "Permission denied reading '$filepath' (re-run with sudo)."
        fi
    else
        append_entry "$label" "SKIPPED" "File or directory '$filepath' does not exist on this host."
    fi
}

run_if_service_exists() {
    local label="$1"
    local svc="$2"

    if systemctl list-unit-files "${svc}.service" >/dev/null 2>&1 && \
       systemctl list-unit-files "${svc}.service" | grep -q "${svc}.service"; then
        run_cmd "$label" "systemctl status ${svc} --no-pager"
    else
        append_entry "$label" "SKIPPED" "Service '${svc}.service' is not installed on this host."
    fi
}

finalize_reports() {
    if [[ "$SECTION_OPEN" == true ]]; then
        echo "</section>" >> "$HTML_REPORT"
    fi
    cat <<EOF >> "$HTML_REPORT"
</div>
</body>
</html>
EOF
}

# ==================== EXECUTION START ====================
init_reports

# 1. Operating System Details
print_section "Operating System Details"
run_cmd "Hostname" "hostnamectl 2>/dev/null || hostname"
run_if_file_exists "OS Release (/etc/os-release)" "/etc/os-release" "cat /etc/os-release"
run_if_file_exists "RedHat/Fedora Release" "/etc/redhat-release" "cat /etc/redhat-release"
run_cmd "Kernel & Architecture" "uname -mrs"

# 2. System Uptime & Timezone
print_section "System Uptime & Timezone"
run_cmd "Current Date & Timezone" "date +'%Y-%m-%d %H:%M:%S %Z (%z)'"
run_if_cmd_exists "Timedatectl Status" "timedatectl" "timedatectl"
run_cmd "System Uptime & Load" "uptime"
run_cmd "Last System Boot" "who -b"

# 3. Logged-In Users
print_section "Current and Previous Logged-In Users"
run_cmd "Active Sessions (w)" "w"
run_cmd "Recent Logins & Reboots (last -Fw -20)" "last -Fw -20"

# 4. Memory & Swap
print_section "Memory & Swap Details"
run_cmd "Memory Usage (free -h)" "free -h"
run_cmd "Swap Devices (swapon --show)" "swapon --show"

# 5. Top Resource-Consuming Processes
print_section "Top CPU & Memory Processes"
run_cmd "Top 10 CPU Processes" "ps -eo pid,ppid,user,%cpu,%mem,comm --sort=-%cpu | head -n 11"
run_cmd "Top 10 Memory Processes" "ps -eo pid,ppid,user,%mem,%cpu,comm --sort=-%mem | head -n 11"

# 6. Filesystem & Storage
print_section "Filesystem Details and Disk Usage"
run_cmd "Block Devices (lsblk)" "lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS"
run_if_cmd_exists "LVM Physical Volumes (pvs)" "pvs" "pvs"
run_if_cmd_exists "LVM Volume Groups (vgs)" "vgs" "vgs"
run_if_cmd_exists "LVM Logical Volumes (lvs)" "lvs" "lvs"
run_if_file_exists "Mount Table (/etc/fstab)" "/etc/fstab" "cat /etc/fstab"
run_cmd "Mounted Filesystem Usage (df -Th)" "df -Th -x tmpfs -x devtmpfs"
run_cmd "Inode Usage (df -ih)" "df -ih -x tmpfs -x devtmpfs"

# 7. Network & DNS
print_section "Network & DNS Details"
run_cmd "IP Addresses (ip -br addr)" "ip -br addr"
run_cmd "Routing Table (ip route)" "ip route show"
run_cmd "Listening Ports (ss -tulpn)" "ss -tulpn"
run_if_file_exists "Static Hosts (/etc/hosts)" "/etc/hosts" "cat /etc/hosts"
run_if_file_exists "DNS Resolver (/etc/resolv.conf)" "/etc/resolv.conf" "cat /etc/resolv.conf"

# 8. Time Synchronization
print_section "Time Synchronization Details"
run_if_service_exists "Chrony Service Status" "chronyd"
run_if_cmd_exists "Chrony Sources" "chronyc" "chronyc sources"
run_if_cmd_exists "Chrony Tracking" "chronyc" "chronyc tracking"

# 9. Package Manager & Firewall
print_section "Package Manager & Firewall Status"
run_if_file_exists "DNF Configuration (/etc/dnf/dnf.conf)" "/etc/dnf/dnf.conf" "cat /etc/dnf/dnf.conf"
run_if_service_exists "Firewalld Service Status" "firewalld"
run_if_cmd_exists "Active Firewall Zones" "firewall-cmd" "firewall-cmd --get-active-zones && firewall-cmd --list-all"

# 10. Systemd Services
print_section "Systemd Services"
run_cmd "Failed Systemd Units" "systemctl --failed --no-pager"
run_cmd "Running Services" "systemctl list-units --type=service --state=running --no-pager"

# 11. Authentication, SSH & Sudoers (Safe Redacted Inspection)
print_section "Authentication, SSH & Sudoers"
run_if_file_exists "NSS Switch (/etc/nsswitch.conf)" "/etc/nsswitch.conf" "grep -vE '^[[:space:]]*(#|$)' /etc/nsswitch.conf"
run_if_file_exists "SSSD Config (secrets redacted)" "/etc/sssd/sssd.conf" "sed -E 's/(ldap_default_authtok[[:space:]]*=).*/\1 [REDACTED]/I' /etc/sssd/sssd.conf"
run_if_service_exists "SSSD Service Status" "sssd"
run_if_service_exists "SSHD Service Status" "sshd"
run_if_file_exists "SSHD Active Directives" "/etc/ssh/sshd_config" "grep -vE '^[[:space:]]*(#|$)' /etc/ssh/sshd_config"
run_if_file_exists "Sudoers Active Rules" "/etc/sudoers" "grep -vE '^[[:space:]]*(#|$)' /etc/sudoers"
run_if_file_exists "Sudoers.d Drop-in Rules" "/etc/sudoers.d" "grep -rnE '^[[:space:]]*[^#[:space:]]' /etc/sudoers.d/ 2>/dev/null || echo 'No custom rules in /etc/sudoers.d/'"

# 12. Cloud Agents (Auto-skipped on non-AWS machines)
print_section "Cloud Management Agents"
run_if_service_exists "Amazon SSM Agent" "amazon-ssm-agent"
run_if_service_exists "Amazon CloudWatch Agent" "amazon-cloudwatch-agent"

finalize_reports

echo "Health check reports generated successfully (permissions 0600):"
echo "  Text Report : $TXT_REPORT"
echo "  HTML Report : $HTML_REPORT"