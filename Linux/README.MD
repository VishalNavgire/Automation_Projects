# Linux Access & Permission Auditor (`Read_Access_Level_For_User_Group_Or_Owner.sh`)

An interactive Bash utility for auditing **User**, **Group**, and **Resource Owner** access levels locally on a Linux host. It is an automated "security badge checker" for a Linux server.
Instead of manually typing five or six different commands and decoding cryptic permission symbols like -rwxr-x---, you give the script a User, Group, or Owner name, and it prints one clean report showing: 

1. Who the account or group is.

2. Whether they have admin (sudo) privileges.

3. Which files and folders they own or can open, written in plain words (Read, Write, Execute).


## How This Script Is Helpful in Real Work

* Fast Security & Admin Audits: Within seconds, you can check whether a teammate, contractor, or service account holds elevated admin rights (wheel or sudo) or owns sensitive configuration folders like /etc or /opt.

* Troubleshooting "Permission Denied" Errors: When a user or application cannot read or run a file, the script shows whether the issue is a missing group membership or restrictive file permissions.

* Trnaslate Linux permission codes: By translating Linux permission codes (0750, r-x) into plain text (Read, Execute (r-x)), you can paste the report directly into an audit review without needing to explain Linux symbols to others.

* Safe to Run Anywhere: The script is strictly read-only—it only views existing permissions and never modifies files, users, or system settings.

---

## Key Linux & Bash Learnings Applied

This script was written to practice production-safe shell scripting and core Linux identity/filesystem concepts:

1. **`set -euo pipefail`:** Ensures predictable error handling by halting on non-zero exit codes, unset variables, or broken pipeline stages.
2. **Enterprise-Compatible Identity Resolution (`getent`):** Uses `getent passwd` and `getent group` instead of parsing `/etc/passwd` directly, supporting both local accounts and Active Directory / LDAP domain-joined Linux servers.
3. **Reliable Permission Extraction (`stat -c`):** Uses `stat` format specifiers (`%A` and `%a`) rather than parsing `ls -l`, preventing field-shift bugs caused by spaces in filenames or symbolic links.
4. **Native String & Substring Manipulation:** Uses Bash parameter expansion (`${raw_type,,}` for lowercase conversion and `${mode:1:3}` / `${mode:4:3}` for slicing owner/group permission triads) to minimize external process calls.
5. **Privilege-Aware Auditing (`$EUID`):** Checks effective user ID at runtime—performing full `sudoers` policy inspection when executed with `sudo`, while still providing identity and filesystem checks when run as a standard user.
6. **Scoped Filesystem Scanning (`find -xdev`):** Targets key operational directories (`/etc`, `/opt`, `/srv`, `/usr/local`, `/var`, `/home`) while avoiding virtual filesystems (`/proc`, `/sys`).

---

## Features & Audit Modes

When executed, the script prompts for one of three audit modes (case-insensitive):

* **`User` (`u`):**
  * Displays UID, primary GID, home directory, and default login shell.
  * Lists all group memberships and flags elevated administrative groups (`wheel`, `sudo`, `root`, `adm`, `docker`, `libvirt`, `systemd-journal`).
  * Inspects `sudo` command privileges via `sudo -l -U <username>` (when run as `root`).
  * Lists sample files/directories owned by the user with decoded `Read, Write, Execute` permissions.
* **`Group` (`g`):**
  * Displays Group ID (GID) and direct group members.
  * Scans `/etc/sudoers` and `/etc/sudoers.d/` for `%<groupname>` escalation rules (when run as `root`).
  * Lists resources assigned to the group along with group-level `rwx` and octal permissions.
* **`Owner` (`o`):**
  * Audits files and directories owned by a specific account, comparing **Owner Access** and **Group Access** side by side alongside full symbolic and octal modes.

---

## Prerequisites

* **OS:** Linux (tested on Fedora Workstation / RHEL-compatible distributions)
* **Shell:** Bash 4.0 or newer (required for `${var,,}` lowercase parameter expansion)
* **Standard Utilities:** `getent`, `id`, `stat`, `find`, `grep`, `sudo`

---

## Usage

1. **Clone the repository and make the script executable:**
   ```bash
   chmod +x check_access_levels.sh
   ```

2. **Run with `sudo` for full `sudoers` and restricted directory visibility:**
   ```bash
   sudo ./check_access_levels.sh
   ```
   *(You can also run `./check_access_levels.sh` without `sudo` for non-privileged account and path checks.)*

3. **Follow the interactive prompts:**
   ```text
   Select access lookup type (User / Group / Owner): User
   Enter Username: vishal
   ```

---

## Sample Output

```text
====================================================================
 USER ACCESS REPORT: vishal (Host: fedora)
====================================================================
Account              : vishal (UID: 1000, Primary GID: 1000)
Home Directory       : /home/vishal
Login Shell          : /bin/bash

====================================================================
 GROUP MEMBERSHIPS
====================================================================
uid=1000(vishal) gid=1000(vishal) groups=1000(vishal),10(wheel)
  [!] Elevated Group Membership Detected: wheel

====================================================================
 SUDO / PRIVILEGE ESCALATION ACCESS
====================================================================
User vishal may run the following commands on fedora:
    (ALL) ALL

====================================================================
 FILES & DIRECTORIES OWNED BY 'vishal' (First 54 matches)
====================================================================
MODE          OCTAL   OWNER ACCESS             PATH
----          -----   ------------             ----
drwx------    0700    Read, Write, Execute (rwx) /home/vishal
-rw-r--r--    0644    Read, Write (rw-)        /home/vishal/.bashrc
-rwxr-xr-x    0755    Read, Write, Execute (rwx) /home/vishal/Read_Access_Level_For_User_Group_Or_Owner.sh
```

---

## Configuration & Safety Guardrails

* **Output Cap (`MAX_RESULTS=54`):** Limits filesystem listings to the first 54 matches by default to prevent terminal flooding when auditing high-volume accounts such as `root`. Adjust `MAX_RESULTS` at the top of the script as needed.
* **Customizing Scan Paths:** Modify the `SEARCH_PATHS` array at the top of the script to add or remove target directories.
* **Read-Only Execution:** The script only reads account metadata and filesystem attributes; it makes no changes to system files or permissions.

---

## 👤 Author
### **Vishal Navgire**  
**Cloud & Endpoint Automation Engineer**

![Azure](https://img.shields.io/badge/Azure-%230072C6.svg?style=for-the-badge&logo=microsoftazure&logoColor=white)
![Microsoft Graph](https://img.shields.io/badge/Microsoft%20Graph-6264A7?style=for-the-badge&logo=microsoft&logoColor=white)
![PowerShell](https://img.shields.io/badge/PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)
![Python](https://img.shields.io/badge/Python-3670A0?style=for-the-badge&logo=python&logoColor=ffdd54)
![Azure%20Functions](https://img.shields.io/badge/Azure%20Functions-0062AD?style=for-the-badge&logo=azurefunctions&logoColor=white)
![Azure%20Automation](https://img.shields.io/badge/Azure%20Automation-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)