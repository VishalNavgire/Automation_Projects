#!/usr/bin/env bash
clear
set -euo pipefail
# -e: Exit immediately if any command returns a non-zero (error) status.
# -u: Treat unset/misspelled variable names as errors instead of empty strings.
# -o pipefail: Mark a pipeline (cmd1 | cmd2) as failed if any command in the chain fails, not just the final one.

# Directories to scan for filesystem permissions (skips virtual filesystems like /proc and /sys)
SEARCH_PATHS=("/etc" "/opt" "/srv" "/usr/local" "/var" "/home")
MAX_RESULTS=54

print_section() {
    printf "\n====================================================================\n"
    printf " %s\n" "$1"
    printf "====================================================================\n"
}

# Converts a 3-character permission triad (e.g., rwx, r-x, ---) into human-readable text
decode_rwx() {
    local triad="$1"
    local perms=()

    [[ "${triad:0:1}" == "r" ]] && perms+=("Read")
    [[ "${triad:1:1}" == "w" ]] && perms+=("Write")
    [[ "${triad:2:1}" =~ [xsS] ]] && perms+=("Execute")
    # s: SUID or SGID special bit is set with execute permission enabled (for example, /usr/bin/passwd shows -rwsr-xr-x).
    # S: SUID or SGID special bit is set without execute permission (rwS).


    if [[ ${#perms[@]} -eq 0 ]]; then
        echo "No Access (---)"
    else
        local joined
        joined=$(printf "%s, " "${perms[@]}")
        echo "${joined%, } (${triad})"
        # $() = Run command; ${} = Read array
    fi
}

# 1. USER AUDIT: Account info, group memberships, sudo privileges, and owned files
audit_user() {
    local username="$1"

    if ! getent passwd "$username" >/dev/null 2>&1; then
        echo "Error: User '$username' does not exist on $(hostname)." >&2
        exit 1
    fi

    print_section "USER ACCESS REPORT: $username (Host: $(hostname))"

    # Account & Shell Details
    local passwd_entry uid gid home_dir shell
    passwd_entry=$(getent passwd "$username")
    uid=$(echo "$passwd_entry" | cut -d: -f3)
    gid=$(echo "$passwd_entry" | cut -d: -f4)
    home_dir=$(echo "$passwd_entry" | cut -d: -f6)
    shell=$(echo "$passwd_entry" | cut -d: -f7)

    printf "%-20s : %s (UID: %s, Primary GID: %s)\n" "Account" "$username" "$uid" "$gid"
    printf "%-20s : %s\n" "Home Directory" "$home_dir"
    printf "%-20s : %s\n" "Login Shell" "$shell"

    # Group Memberships & Elevated Role Check
    print_section "GROUP MEMBERSHIPS"
    id "$username"
    local groups_list
    groups_list=$(id -Gn "$username")
    for priv_grp in wheel sudo root adm docker libvirt systemd-journal; do
        if [[ " $groups_list " == *" $priv_grp "* ]]; then
            printf "  [!] Elevated Group Membership Detected: %s\n" "$priv_grp"
        fi
    done

    # Sudo Privileges
    print_section "SUDO / PRIVILEGE ESCALATION ACCESS"
    if [[ $EUID -eq 0 ]]; then
        sudo -l -U "$username" 2>/dev/null || echo "No sudo privileges assigned to $username."
    else
        echo "Skipped detailed 'sudo -l' check (run this script with 'sudo' to inspect sudoers rules)."
    fi

    # Filesystem Ownership Sample
    print_section "FILES & DIRECTORIES OWNED BY '$username' (First $MAX_RESULTS matches)"
    printf "%-13s %-7s %-24s %s\n" "MODE" "OCTAL" "OWNER ACCESS" "PATH"
    printf "%-13s %-7s %-24s %s\n" "----" "-----" "------------" "----"

    local count=0
    while IFS= read -r item; do
    # IFS= prevents Bash from trimming leading or trailing spaces if a filename has spaces.Every space and backslash is preserved exactly as written.
        [[ -z "$item" ]] && continue
        local mode octal owner_triad
        mode=$(stat -c "%A" "$item" 2>/dev/null) || continue
        octal=$(stat -c "%a" "$item" 2>/dev/null) || continue
        owner_triad="${mode:1:3}"
        printf "%-13s %-7s %-24s %s\n" "$mode" "0$octal" "$(decode_rwx "$owner_triad")" "$item"
        count=$((count + 1))
        [[ $count -ge $MAX_RESULTS ]] && break
    done < <(find "${SEARCH_PATHS[@]}" -xdev -user "$username" 2>/dev/null || true)
    #< <(...) (Process Substitution) streams find results directly into the while loop without creating a subshell.
    # When you pipe a command into a while loop (cmd | while read ...), Bash runs the loop in a subshell, meaning any variables modified inside the loop disappear 
        # once it finishes. Feeding the loop with process substitution keeps variables in your main shell:bash
            # count=0
            # while read -r line; do
            #     ((count++))
            # done < <(ls -1 /etc)

    # echo "Total items: $count" # Works! (Would print 0 if using a standard pi
    # -xdev stops find from crossing into virtual kernel directories like /proc or /sys.
    # This keeps the scan on your main disk partition and prevents find from wandering into virtual kernel filesystems (like /proc or /sys) or external network mounts.

    [[ $count -eq 0 ]] && echo "No files owned by '$username' found in scanned paths."
}

# 2. GROUP AUDIT: GID, members, sudoers rules, and group-level file permissions
audit_group() {
    local groupname="$1"

    if ! getent group "$groupname" >/dev/null 2>&1; then
        echo "Error: Group '$groupname' does not exist on $(hostname)." >&2
        exit 1
    fi

    print_section "GROUP ACCESS REPORT: $groupname (Host: $(hostname))"

    local group_entry gid members
    group_entry=$(getent group "$groupname")
    gid=$(echo "$group_entry" | cut -d: -f3)
    members=$(echo "$group_entry" | cut -d: -f4)

    printf "%-20s : %s\n" "Group Name" "$groupname"
    printf "%-20s : %s\n" "Group ID (GID)" "$gid"
    printf "%-20s : %s\n" "Direct Members" "${members:-None (or primary group only)}"

    # Sudoers Rules for Group
    print_section "SUDOERS RULES FOR GROUP '%$groupname'"
    if [[ $EUID -eq 0 ]]; then
        grep -rnE "^[[:space:]]*%${groupname}\b" /etc/sudoers /etc/sudoers.d/ 2>/dev/null || \
            echo "No explicit '%$groupname' entries found in /etc/sudoers or /etc/sudoers.d/."

        # Used grep instead of the sudo -l -U as this command only accepts individual usernames, not group names. To see what admin privileges a group grants, we inspect /etc/sudoers and /etc/sudoers.d/ directly.
        # -r: Searches recursively through every drop-in config file inside /etc/sudoers.d/.
        # -n: Prints the exact line number where each rule is defined.
        # -E: Enables Extended Regular Expressions.
        # ^: Anchors the match to the very beginning of the line, which automatically skips commented-out lines starting with #.
    else
        echo "Skipped /etc/sudoers scan (run this script with 'sudo' to inspect sudoers files)."
    fi

    # Group Permissions on Files & Directories
    print_section "RESOURCES ASSIGNED TO GROUP '$groupname' (First $MAX_RESULTS matches)"
    printf "%-13s %-7s %-24s %s\n" "MODE" "OCTAL" "GROUP ACCESS" "PATH"
    printf "%-13s %-7s %-24s %s\n" "----" "-----" "------------" "----"

    local count=0
    while IFS= read -r item; do
        [[ -z "$item" ]] && continue
        local mode octal group_triad
        mode=$(stat -c "%A" "$item" 2>/dev/null) || continue
        octal=$(stat -c "%a" "$item" 2>/dev/null) || continue
        group_triad="${mode:4:3}"
        printf "%-13s %-7s %-24s %s\n" "$mode" "0$octal" "$(decode_rwx "$group_triad")" "$item"
        count=$((count + 1))
        [[ $count -ge $MAX_RESULTS ]] && break
    done < <(find "${SEARCH_PATHS[@]}" -xdev -group "$groupname" 2>/dev/null || true)

    [[ $count -eq 0 ]] && echo "No files assigned to group '$groupname' found in scanned paths."
}

# 3. OWNER AUDIT: Detailed Owner/Group/Other permission breakdown for a resource owner
audit_owner() {
    local ownername="$1"

    if ! getent passwd "$ownername" >/dev/null 2>&1; then
        echo "Error: Owner '$ownername' is not a valid local or domain user on $(hostname)." >&2
        exit 1
    fi

    print_section "FILESYSTEM OWNER ACCESS REPORT: $ownername (Host: $(hostname))"
    printf "%-13s %-7s %-22s %-22s %s\n" "FULL MODE" "OCTAL" "OWNER ACCESS" "GROUP ACCESS" "PATH"
    printf "%-13s %-7s %-22s %-22s %s\n" "---------" "-----" "------------" "------------" "----"

    local count=0
    while IFS= read -r item; do
        [[ -z "$item" ]] && continue
        local mode octal owner_triad group_triad
        mode=$(stat -c "%A" "$item" 2>/dev/null) || continue
        octal=$(stat -c "%a" "$item" 2>/dev/null) || continue
        owner_triad="${mode:1:3}"
        group_triad="${mode:4:3}"
        printf "%-13s %-7s %-22s %-22s %s\n" \
            "$mode" "0$octal" "$(decode_rwx "$owner_triad")" "$(decode_rwx "$group_triad")" "$item"
        count=$((count + 1))
        [[ $count -ge $MAX_RESULTS ]] && break
    done < <(find "${SEARCH_PATHS[@]}" -xdev -user "$ownername" 2>/dev/null || true)

    if [[ $count -eq 0 ]]; then
        echo "No files owned by '$ownername' found in scanned paths."
    else
        printf "\nDisplayed %d item(s). Special bits: 's'/'S' = SUID/SGID, 't'/'T' = Sticky Bit.\n" "$count"
    fi
}

# --- Main Interactive Prompt ---
if [[ $EUID -ne 0 ]]; then
    echo "[Note] Running as standard user. Use 'sudo $0' for complete sudoers and restricted folder access."
fi

read -rp "Select access lookup type (User / Group / Owner): " raw_type
lookup_type="${raw_type,,}" # Convert input to lowercase

case "$lookup_type" in
    user|u)
        read -rp "Enter Username: " target_name
        [[ -z "$target_name" ]] && { echo "Error: Username cannot be empty." >&2; exit 1; }
        audit_user "$target_name"
        ;;
    group|g)
        read -rp "Enter Group name: " target_name
        [[ -z "$target_name" ]] && { echo "Error: Group name cannot be empty." >&2; exit 1; }
        audit_group "$target_name"
        ;;
    owner|o)
        read -rp "Enter Owner name: " target_name
        [[ -z "$target_name" ]] && { echo "Error: Owner name cannot be empty." >&2; exit 1; }
        audit_owner "$target_name"
        ;;
    *)
        echo "Invalid selection '$raw_type'. Please enter User, Group, or Owner." >&2
        exit 1
        ;;
esac