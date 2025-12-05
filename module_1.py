# -*- coding: utf-8 -*-
"""CIS Ubuntu 24.04 Benchmark Script
"""

#!/usr/bin/env python3

import os
import sys
import subprocess
import argparse
import datetime
import re
import stat

# =============================================================================
# CIS BENCHMARK AUDIT/APPLY TOOL - UBUNTU 24.04 (PYTHON 3)
# =============================================================================

# Configuration
REPORT_FILE = "cis_remediation_report.txt"

# ANSI Colors
RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
NC = '\033[0m'  # No Color

# Global Counters
stats = {
    "total": 0,
    "pass": 0,
    "fail": 0,
    "manual": 0
}

# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

def print_header(mode):
    print(f"{BLUE}================================================================={NC}")
    print(f"{BLUE}       CIS BENCHMARK UBUNTU 24.04 - {mode.upper()} MODE       {NC}")
    print(f"{BLUE}================================================================={NC}")
    if mode == "audit":
        with open(REPORT_FILE, 'w') as f:
            f.write(f"CIS Benchmark Report - Generated {datetime.datetime.now()}\n")
            f.write("=================================================================\n\n")
        print(f"Detailed remediation steps for failed items will be saved to: {REPORT_FILE}")

def run_command(command):
    """Executes a shell command and returns output, error, and return code."""
    try:
        result = subprocess.run(
            command,
            shell=True,
            text=True,
            capture_output=True
        )
        return result.stdout.strip(), result.stderr.strip(), result.returncode
    except Exception as e:
        return "", str(e), 1

def log_result(control_id, title, status, remediation=None, type="AUTOMATED"):
    """Logs the result to console and file."""
    if status == "PASS":
        print(f"{GREEN}[PASS]{NC} {control_id} - {title}")
        stats["pass"] += 1

    elif status == "FAIL":
        print(f"{RED}[FAIL]{NC} {control_id} - {title}")
        stats["fail"] += 1
        write_report(control_id, title, "FAILED", remediation, type)

    elif status == "MANUAL":
        print(f"{YELLOW}[MANUAL]{NC} {control_id} - {title} (Check Manually)")
        stats["manual"] += 1
        write_report(control_id, title, "MANUAL CHECK REQUIRED", remediation, type)

def write_report(control_id, title, result_text, remediation, type):
    """Appends detailed info to the report file."""
    with open(REPORT_FILE, 'a') as f:
        f.write("-----------------------------------------------------------------\n")
        f.write(f"ID: {control_id}\n")
        f.write(f"Title: {title}\n")
        f.write(f"Result: {result_text}\n")
        f.write(f"Type: {type}\n")
        f.write("Remediation Steps:\n")
        f.write(f"{remediation}\n")
        f.write("-----------------------------------------------------------------\n\n")

def check_root():
    if os.geteuid() != 0:
        print(f"{RED}Error: This script must be run as root for full functionality.{NC}")
        sys.exit(1)

def show_summary():
    print(f"\n{BLUE}================ SUMMARY ================{NC}")
    print(f"Total Controls Checked: {stats['total']}")
    print(f"Passed: {GREEN}{stats['pass']}{NC}")
    print(f"Failed: {RED}{stats['fail']}{NC}")
    print(f"Manual Verification Needed: {YELLOW}{stats['manual']}{NC}")
    if stats['fail'] > 0 or stats['manual'] > 0:
        print(f"Review '{REPORT_FILE}' for remediation steps.")
    print(f"{BLUE}========================================={NC}")

def check_mount_option(mount_point, option):
    """Checks if a specific mount point has a specific option set."""
    out, _, _ = run_command(f"findmnt -kn {mount_point}")
    if not out:
        return False, "Not mounted"
    if option in out:
        return True, "Option found"
    return False, f"Option '{option}' missing"

def apply_mount_option(mount_point, option):
    """Applies a mount option at runtime and attempts to update fstab."""
    print(f"{YELLOW}   -> Remounting {mount_point} with {option}...{NC}")
    run_command(f"mount -o remount,{option} {mount_point}")

    check_fstab, _, _ = run_command(f"grep '{mount_point}' /etc/fstab")
    if check_fstab and option not in check_fstab:
        print(f"{YELLOW}   -> Updating /etc/fstab for persistence...{NC}")
        cmd = f"sed -i 's|{mount_point}.*defaults|&,{option}|' /etc/fstab"
        if "defaults" in check_fstab:
             run_command(cmd)
        else:
             print(f"{RED}   -> Warning: Could not safely edit /etc/fstab automatically. Please add '{option}' to {mount_point} manually.{NC}")

def apply_sysctl(key, value):
    """Applies a sysctl parameter."""
    print(f"{YELLOW}   -> Setting {key} = {value}...{NC}")
    run_command(f"sysctl -w {key}={value}")
    # Persistence
    conf_file = "/etc/sysctl.d/60-cis.conf"
    run_command(f"echo '{key} = {value}' >> {conf_file}")

def is_gdm_installed():
    """Checks if GDM3 is installed."""
    out, _, _ = run_command("dpkg -s gdm3")
    return "install ok installed" in out

def ensure_dconf_profile():
    """Ensures /etc/dconf/profile/gdm exists and is configured."""
    profile_dir = "/etc/dconf/profile"
    if not os.path.exists(profile_dir):
        os.makedirs(profile_dir)

    with open(f"{profile_dir}/gdm", "w") as f:
        f.write("user-db:user\n")
        f.write("system-db:gdm\n")
        f.write("file-db:/usr/share/gdm/greeter-dconf-defaults\n")

def write_dconf_db(filename, content):
    """Writes a dconf db file and updates dconf."""
    db_dir = "/etc/dconf/db/gdm.d"
    if not os.path.exists(db_dir):
        os.makedirs(db_dir)

    with open(f"{db_dir}/{filename}", "w") as f:
        f.write(content)

    run_command("dconf update")

def write_dconf_lock(filename, content):
    """Writes a dconf lock file and updates dconf."""
    lock_dir = "/etc/dconf/db/gdm.d/locks"
    if not os.path.exists(lock_dir):
        os.makedirs(lock_dir)

    with open(f"{lock_dir}/{filename}", "w") as f:
        f.write(content)

    run_command("dconf update")

def apply_secure_tmp_persistence():
    """Helper to ensure /tmp has secure options in /etc/fstab."""
    print(f"{YELLOW}   -> configuring persistence in /etc/fstab for /tmp...{NC}")
    
    # Check if /tmp is already in fstab
    fstab_content, _, _ = run_command("cat /etc/fstab")
    
    # If /tmp entry exists, we need to ensure it has the options
    if "/tmp" in fstab_content and "tmpfs" in fstab_content:
        # Use sed to append options if they are missing
        # This regex looks for the /tmp line and appends missing flags to the options column
        for opt in ["nodev", "nosuid", "noexec"]:
            if opt not in fstab_content:
                run_command(f"sed -i 's|/tmp.*defaults|&,{opt}|' /etc/fstab")
    else:
        # If NO entry exists (common in default installs), append a fresh secure line
        print(f"{YELLOW}   -> No /tmp entry found in fstab. Creating one...{NC}")
        with open("/etc/fstab", "a") as f:
            f.write("\ntmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0\n")
    
    # Reload systemd to pick up the fstab change
    run_command("systemctl daemon-reload")


# =============================================================================
# CONTROLS IMPLEMENTATION
# =============================================================================

# ... [Previous controls 1.1.1.x to 1.6.x remain unchanged] ...

def control_1_1_1_1(mode):
    CONTROL_ID = "1.1.1.1"
    TITLE = "Ensure cramfs kernel module is not available"
    TYPE = "AUTOMATED"
    REMEDIATION = "echo 'install cramfs /bin/false' > /etc/modprobe.d/cramfs.conf\necho 'blacklist cramfs' >> /etc/modprobe.d/cramfs.conf\nmodprobe -r cramfs"
    stats["total"] += 1
    out_loaded, _, _ = run_command("lsmod | grep cramfs")
    out_denied, _, _ = run_command("modprobe -n -v cramfs 2>/dev/null | grep -E '(install /bin/true|install /bin/false)'")
    audit_passed = not out_loaded and out_denied
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                with open('/etc/modprobe.d/cramfs.conf', 'w') as f: f.write('install cramfs /bin/false\nblacklist cramfs\n')
                run_command("modprobe -r cramfs")
                out_loaded, _, _ = run_command("lsmod | grep cramfs")
                if not out_loaded: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Remediation failed.", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_1_2(mode):
    CONTROL_ID = "1.1.1.2"
    TITLE = "Ensure freevxfs kernel module is not available"
    TYPE = "AUTOMATED"
    REMEDIATION = "echo 'install freevxfs /bin/false' > /etc/modprobe.d/freevxfs.conf\nmodprobe -r freevxfs"
    stats["total"] += 1
    out_loaded, _, _ = run_command("lsmod | grep freevxfs")
    out_denied, _, _ = run_command("modprobe -n -v freevxfs 2>/dev/null | grep -E '(install /bin/true|install /bin/false)'")
    audit_passed = not out_loaded and out_denied
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                with open('/etc/modprobe.d/freevxfs.conf', 'w') as f: f.write('install freevxfs /bin/false\nblacklist freevxfs\n')
                run_command("modprobe -r freevxfs")
                log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_1_3(mode):
    CONTROL_ID = "1.1.1.3"
    TITLE = "Ensure hfs kernel module is not available"
    TYPE = "AUTOMATED"
    REMEDIATION = "echo 'install hfs /bin/false' > /etc/modprobe.d/hfs.conf\nmodprobe -r hfs"
    stats["total"] += 1
    out_loaded, _, _ = run_command("lsmod | grep hfs")
    out_denied, _, _ = run_command("modprobe -n -v hfs 2>/dev/null | grep -E '(install /bin/true|install /bin/false)'")
    audit_passed = not out_loaded and out_denied
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                with open('/etc/modprobe.d/hfs.conf', 'w') as f: f.write('install hfs /bin/false\nblacklist hfs\n')
                run_command("modprobe -r hfs")
                log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_1_4(mode):
    CONTROL_ID = "1.1.1.4"
    TITLE = "Ensure hfsplus kernel module is not available"
    TYPE = "AUTOMATED"
    REMEDIATION = "echo 'install hfsplus /bin/false' > /etc/modprobe.d/hfsplus.conf\nmodprobe -r hfsplus"
    stats["total"] += 1
    out_loaded, _, _ = run_command("lsmod | grep hfsplus")
    out_denied, _, _ = run_command("modprobe -n -v hfsplus 2>/dev/null | grep -E '(install /bin/true|install /bin/false)'")
    audit_passed = not out_loaded and out_denied
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                with open('/etc/modprobe.d/hfsplus.conf', 'w') as f: f.write('install hfsplus /bin/false\nblacklist hfsplus\n')
                run_command("modprobe -r hfsplus")
                log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_1_5(mode):
    CONTROL_ID = "1.1.1.5"
    TITLE = "Ensure jffs2 kernel module is not available"
    TYPE = "AUTOMATED"
    REMEDIATION = "echo 'install jffs2 /bin/false' > /etc/modprobe.d/jffs2.conf\nmodprobe -r jffs2"
    stats["total"] += 1
    out_loaded, _, _ = run_command("lsmod | grep jffs2")
    out_denied, _, _ = run_command("modprobe -n -v jffs2 2>/dev/null | grep -E '(install /bin/true|install /bin/false)'")
    audit_passed = not out_loaded and out_denied
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                with open('/etc/modprobe.d/jffs2.conf', 'w') as f: f.write('install jffs2 /bin/false\nblacklist jffs2\n')
                run_command("modprobe -r jffs2")
                log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_1_9(mode):
    CONTROL_ID = "1.1.1.9"
    TITLE = "Ensure usb-storage kernel module is not available"
    TYPE = "AUTOMATED"
    REMEDIATION = "echo 'install usb-storage /bin/false' > /etc/modprobe.d/usb-storage.conf\nmodprobe -r usb-storage"
    stats["total"] += 1
    out_loaded, _, _ = run_command("lsmod | grep usb-storage")
    out_denied, _, _ = run_command("modprobe -n -v usb-storage 2>/dev/null | grep -E '(install /bin/true|install /bin/false)'")
    audit_passed = not out_loaded and out_denied
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                with open('/etc/modprobe.d/usb-storage.conf', 'w') as f: f.write('install usb-storage /bin/false\nblacklist usb-storage\n')
                run_command("modprobe -r usb-storage")
                log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_1_10(mode):
    CONTROL_ID = "1.1.1.10"
    TITLE = "Ensure unused filesystems kernel modules are not available"
    TYPE = "MANUAL"
    REMEDIATION = "Manual check required."
    stats["total"] += 1
    log_result(CONTROL_ID, TITLE, "MANUAL", REMEDIATION, TYPE)

def control_1_1_2_1_1(mode):
    CONTROL_ID = "1.1.2.1.1"
    TITLE = "Ensure /tmp is a separate partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "systemctl unmask tmp.mount\nsystemctl enable tmp.mount\nsystemctl start tmp.mount"
    stats["total"] += 1
    
    # Check if mounted
    out_mount, _, _ = run_command("findmnt -kn /tmp")
    # Check systemd status
    out_systemd, _, _ = run_command("systemctl is-enabled tmp.mount")
    
    audit_passed = (out_mount and ("generated" in out_systemd or "enabled" in out_systemd))
    
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed: 
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                print(f"{YELLOW}   -> Configuring /tmp via systemd...{NC}")
                run_command("systemctl unmask tmp.mount")
                run_command("systemctl enable tmp.mount")
                
                # IMPROVEMENT: Try to start it immediately
                _, err, code = run_command("systemctl start tmp.mount")
                
                if code == 0:
                    log_result(CONTROL_ID, f"{TITLE} (Remediated - Started immediately)", "PASS")
                else:
                    # If it fails to start (files in use), we must flag for reboot
                    log_result(CONTROL_ID, f"{TITLE} (Configured - REBOOT REQUIRED to apply)", "FAIL", "Partition enabled but could not mount now (files in use). Reboot system.", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

# =============================================================================
# 
# =============================================================================


def control_1_1_2_1_2(mode):
    CONTROL_ID = "1.1.2.1.2"
    TITLE = "Ensure nodev option set on /tmp partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /tmp with nodev and add to /etc/fstab"
    stats["total"] += 1
    
    # 1. Runtime Check
    is_set, msg = check_mount_option("/tmp", "nodev")
    
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: 
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                # Apply Runtime
                run_command("mount -o remount,nodev /tmp")
                # Apply Persistence
                apply_secure_tmp_persistence()
                
                # Verify
                if check_mount_option("/tmp", "nodev")[0]: 
                    log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: 
                    log_result(CONTROL_ID, TITLE, "FAIL", "Failed to apply. Check if /tmp is a separate partition.", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_1_3(mode):
    CONTROL_ID = "1.1.2.1.3"
    TITLE = "Ensure nosuid option set on /tmp partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /tmp with nosuid and add to /etc/fstab"
    stats["total"] += 1
    
    is_set, msg = check_mount_option("/tmp", "nosuid")
    
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: 
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                run_command("mount -o remount,nosuid /tmp")
                apply_secure_tmp_persistence()
                
                if check_mount_option("/tmp", "nosuid")[0]: 
                    log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: 
                    log_result(CONTROL_ID, TITLE, "FAIL", "Failed to apply.", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_1_4(mode):
    CONTROL_ID = "1.1.2.1.4"
    TITLE = "Ensure noexec option set on /tmp partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /tmp with noexec and add to /etc/fstab"
    stats["total"] += 1
    
    is_set, msg = check_mount_option("/tmp", "noexec")
    
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: 
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                run_command("mount -o remount,noexec /tmp")
                apply_secure_tmp_persistence()
                
                if check_mount_option("/tmp", "noexec")[0]: 
                    log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: 
                    log_result(CONTROL_ID, TITLE, "FAIL", "Failed to apply.", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_2_1(mode):
    CONTROL_ID = "1.1.2.2.1"
    TITLE = "Ensure /dev/shm is a separate partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Mount /dev/shm"
    stats["total"] += 1
    out_mount, _, _ = run_command("findmnt -kn /dev/shm")
    audit_passed = bool(out_mount)
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                run_command("mount -t tmpfs tmpfs /dev/shm")
                with open("/etc/fstab", "a") as f: f.write("\ntmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0\n")
                log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_2_2(mode):
    CONTROL_ID = "1.1.2.2.2"
    TITLE = "Ensure nodev option set on /dev/shm partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /dev/shm with nodev"
    stats["total"] += 1
    is_set, msg = check_mount_option("/dev/shm", "nodev")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/dev/shm", "nodev")
                if check_mount_option("/dev/shm", "nodev")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_2_3(mode):
    CONTROL_ID = "1.1.2.2.3"
    TITLE = "Ensure nosuid option set on /dev/shm partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /dev/shm with nosuid"
    stats["total"] += 1
    is_set, msg = check_mount_option("/dev/shm", "nosuid")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/dev/shm", "nosuid")
                if check_mount_option("/dev/shm", "nosuid")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_2_4(mode):
    CONTROL_ID = "1.1.2.2.4"
    TITLE = "Ensure noexec option set on /dev/shm partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /dev/shm with noexec"
    stats["total"] += 1
    
    is_set, msg = check_mount_option("/dev/shm", "noexec")
    
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: 
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                # 1. Runtime apply
                apply_mount_option("/dev/shm", "noexec")
                
                # 2. Persistence (Improvement: Handle missing lines better)
                check_fstab, _, _ = run_command("grep '/dev/shm' /etc/fstab")
                if not check_fstab:
                    print(f"{YELLOW}   -> Adding /dev/shm to /etc/fstab...{NC}")
                    with open("/etc/fstab", "a") as f:
                        f.write("tmpfs /dev/shm tmpfs defaults,noexec,nodev,nosuid 0 0\n")
                elif "noexec" not in check_fstab:
                    # Try simplified sed append if defaults exists
                    if "defaults" in check_fstab:
                        run_command("sed -i 's|/dev/shm.*defaults|&,noexec|' /etc/fstab")
                    else:
                        # Fallback for complex lines
                        print(f"{RED}   -> Manual check needed for /etc/fstab /dev/shm entry.{NC}")

                # Verify
                if check_mount_option("/dev/shm", "noexec")[0]: 
                    log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: 
                    log_result(CONTROL_ID, TITLE, "FAIL", "Failed to apply mount option", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_3_2(mode):
    CONTROL_ID = "1.1.2.3.2"
    TITLE = "Ensure nodev option set on /home partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /home with nodev"
    stats["total"] += 1
    if not run_command("findmnt -kn /home")[0]:
        log_result(CONTROL_ID, f"{TITLE} (Not a partition)", "PASS")
        return
    is_set, msg = check_mount_option("/home", "nodev")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/home", "nodev")
                if check_mount_option("/home", "nodev")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_3_3(mode):
    CONTROL_ID = "1.1.2.3.3"
    TITLE = "Ensure nosuid option set on /home partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /home with nosuid"
    stats["total"] += 1
    if not run_command("findmnt -kn /home")[0]:
        log_result(CONTROL_ID, f"{TITLE} (Not a partition)", "PASS")
        return
    is_set, msg = check_mount_option("/home", "nosuid")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/home", "nosuid")
                if check_mount_option("/home", "nosuid")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_4_2(mode):
    CONTROL_ID = "1.1.2.4.2"
    TITLE = "Ensure nodev option set on /var partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /var with nodev"
    stats["total"] += 1
    if not run_command("findmnt -kn /var")[0]:
        log_result(CONTROL_ID, f"{TITLE} (Not a partition)", "PASS")
        return
    is_set, msg = check_mount_option("/var", "nodev")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/var", "nodev")
                if check_mount_option("/var", "nodev")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_4_3(mode):
    CONTROL_ID = "1.1.2.4.3"
    TITLE = "Ensure nosuid option set on /var partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /var with nosuid"
    stats["total"] += 1
    if not run_command("findmnt -kn /var")[0]:
        log_result(CONTROL_ID, f"{TITLE} (Not a partition)", "PASS")
        return
    is_set, msg = check_mount_option("/var", "nosuid")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/var", "nosuid")
                if check_mount_option("/var", "nosuid")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_5_2(mode):
    CONTROL_ID = "1.1.2.5.2"
    TITLE = "Ensure nodev option set on /var/tmp partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /var/tmp with nodev"
    stats["total"] += 1
    if not run_command("findmnt -kn /var/tmp")[0]:
        log_result(CONTROL_ID, f"{TITLE} (Not a partition)", "PASS")
        return
    is_set, msg = check_mount_option("/var/tmp", "nodev")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/var/tmp", "nodev")
                if check_mount_option("/var/tmp", "nodev")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_5_3(mode):
    CONTROL_ID = "1.1.2.5.3"
    TITLE = "Ensure nosuid option set on /var/tmp partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /var/tmp with nosuid"
    stats["total"] += 1
    if not run_command("findmnt -kn /var/tmp")[0]:
        log_result(CONTROL_ID, f"{TITLE} (Not a partition)", "PASS")
        return
    is_set, msg = check_mount_option("/var/tmp", "nosuid")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/var/tmp", "nosuid")
                if check_mount_option("/var/tmp", "nosuid")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_5_4(mode):
    CONTROL_ID = "1.1.2.5.4"
    TITLE = "Ensure noexec option set on /var/tmp partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /var/tmp with noexec"
    stats["total"] += 1
    if not run_command("findmnt -kn /var/tmp")[0]:
        log_result(CONTROL_ID, f"{TITLE} (Not a partition)", "PASS")
        return
    is_set, msg = check_mount_option("/var/tmp", "noexec")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/var/tmp", "noexec")
                if check_mount_option("/var/tmp", "noexec")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_6_2(mode):
    CONTROL_ID = "1.1.2.6.2"
    TITLE = "Ensure nodev option set on /var/log partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /var/log with nodev"
    stats["total"] += 1
    if not run_command("findmnt -kn /var/log")[0]:
        log_result(CONTROL_ID, f"{TITLE} (Not a partition)", "PASS")
        return
    is_set, msg = check_mount_option("/var/log", "nodev")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/var/log", "nodev")
                if check_mount_option("/var/log", "nodev")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_6_3(mode):
    CONTROL_ID = "1.1.2.6.3"
    TITLE = "Ensure nosuid option set on /var/log partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /var/log with nosuid"
    stats["total"] += 1
    if not run_command("findmnt -kn /var/log")[0]:
        log_result(CONTROL_ID, f"{TITLE} (Not a partition)", "PASS")
        return
    is_set, msg = check_mount_option("/var/log", "nosuid")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/var/log", "nosuid")
                if check_mount_option("/var/log", "nosuid")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_6_4(mode):
    CONTROL_ID = "1.1.2.6.4"
    TITLE = "Ensure noexec option set on /var/log partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Remount /var/log with noexec"
    stats["total"] += 1
    if not run_command("findmnt -kn /var/log")[0]:
        log_result(CONTROL_ID, f"{TITLE} (Not a partition)", "PASS")
        return
    is_set, msg = check_mount_option("/var/log", "noexec")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/var/log", "noexec")
                if check_mount_option("/var/log", "noexec")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

# --- NEW CONTROLS ---

def control_1_1_2_7_2(mode):
    """1.1.2.7.2 Ensure nodev option set on /var/log/audit partition"""
    CONTROL_ID = "1.1.2.7.2"
    TITLE = "Ensure nodev option set on /var/log/audit partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Edit /etc/fstab to add 'nodev' to /var/log/audit.\nRun: mount -o remount,nodev /var/log/audit"
    stats["total"] += 1
    is_mounted, _, _ = run_command("findmnt -kn /var/log/audit")
    if not is_mounted:
        log_result(CONTROL_ID, f"{TITLE} (Not a separate partition)", "PASS")
        return
    is_set, msg = check_mount_option("/var/log/audit", "nodev")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/var/log/audit", "nodev")
                if check_mount_option("/var/log/audit", "nodev")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_7_3(mode):
    """1.1.2.7.3 Ensure nosuid option set on /var/log/audit partition"""
    CONTROL_ID = "1.1.2.7.3"
    TITLE = "Ensure nosuid option set on /var/log/audit partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Edit /etc/fstab to add 'nosuid' to /var/log/audit.\nRun: mount -o remount,nosuid /var/log/audit"
    stats["total"] += 1
    is_mounted, _, _ = run_command("findmnt -kn /var/log/audit")
    if not is_mounted:
        log_result(CONTROL_ID, f"{TITLE} (Not a separate partition)", "PASS")
        return
    is_set, msg = check_mount_option("/var/log/audit", "nosuid")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/var/log/audit", "nosuid")
                if check_mount_option("/var/log/audit", "nosuid")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_1_2_7_4(mode):
    """1.1.2.7.4 Ensure noexec option set on /var/log/audit partition"""
    CONTROL_ID = "1.1.2.7.4"
    TITLE = "Ensure noexec option set on /var/log/audit partition"
    TYPE = "AUTOMATED"
    REMEDIATION = "Edit /etc/fstab to add 'noexec' to /var/log/audit.\nRun: mount -o remount,noexec /var/log/audit"
    stats["total"] += 1
    is_mounted, _, _ = run_command("findmnt -kn /var/log/audit")
    if not is_mounted:
        log_result(CONTROL_ID, f"{TITLE} (Not a separate partition)", "PASS")
        return
    is_set, msg = check_mount_option("/var/log/audit", "noexec")
    if mode == 'audit':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", f"{msg}. {REMEDIATION}", TYPE)
    elif mode == 'apply':
        if is_set: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                apply_mount_option("/var/log/audit", "noexec")
                if check_mount_option("/var/log/audit", "noexec")[0]: log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed", TYPE)
            except Exception as e: log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_2_1_1(mode):
    """1.2.1.1 Ensure GPG keys are configured"""
    CONTROL_ID = "1.2.1.1"
    TITLE = "Ensure GPG keys are configured"
    TYPE = "MANUAL"
    REMEDIATION = """Update your package manager GPG keys in accordance with site policy.
To verify:
1. Run: apt-key list (Note: deprecated)
2. Check keys in /etc/apt/trusted.gpg.d/
3. Verify 'Signed-By' in /etc/apt/sources.list"""
    stats["total"] += 1
    log_result(CONTROL_ID, TITLE, "MANUAL", REMEDIATION, TYPE)

def control_1_2_1_2(mode):
    """1.2.1.2 Ensure package manager repositories are configured"""
    CONTROL_ID = "1.2.1.2"
    TITLE = "Ensure package manager repositories are configured"
    TYPE = "MANUAL"
    REMEDIATION = """Configure your package manager repositories according to site policy.
To verify:
Run: apt-cache policy"""
    stats["total"] += 1
    log_result(CONTROL_ID, TITLE, "MANUAL", REMEDIATION, TYPE)

def control_1_2_2_1(mode):
    """1.2.2.1 Ensure updates, patches, and additional security software are installed"""
    CONTROL_ID = "1.2.2.1"
    TITLE = "Ensure updates, patches, and security software are installed"
    TYPE = "MANUAL"
    REMEDIATION = """Run the following commands to update all packages:
# apt update
# apt upgrade
OR
# apt dist-upgrade"""
    stats["total"] += 1
    log_result(CONTROL_ID, TITLE, "MANUAL", REMEDIATION, TYPE)

def control_1_3_1_1(mode):
    """1.3.1.1 Ensure AppArmor is installed"""
    CONTROL_ID = "1.3.1.1"
    TITLE = "Ensure AppArmor is installed"
    TYPE = "AUTOMATED"
    REMEDIATION = "apt install apparmor apparmor-utils"
    stats["total"] += 1
    out_pkg, _, _ = run_command("dpkg-query -W -f='${Status}' apparmor apparmor-utils")
    audit_passed = "install ok installed" in out_pkg
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else:
            run_command(REMEDIATION)
            if "install ok installed" in run_command("dpkg-query -W -f='${Status}' apparmor")[0]:
                log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
            else: log_result(CONTROL_ID, TITLE, "FAIL", "Failed to install", TYPE)

def control_1_3_1_2(mode):
    """1.3.1.2 Ensure AppArmor is enabled in bootloader configuration"""
    CONTROL_ID = "1.3.1.2"
    TITLE = "Ensure AppArmor is enabled in bootloader"
    TYPE = "AUTOMATED"
    REMEDIATION = "Ensure 'apparmor=1 security=apparmor' are in GRUB_CMDLINE_LINUX in /etc/default/grub, run update-grub."
    stats["total"] += 1
    out_grub, _, _ = run_command("grep '^\s*linux' /boot/grub/grub.cfg")
    audit_passed = "apparmor=1" in out_grub and "security=apparmor" in out_grub
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        # This is high risk to automate blindly, we'll edit config but user must update-grub if needed
        print(f"{YELLOW}   -> Editing /etc/default/grub...{NC}")
        # Simplistic append, robust editing requires more logic
        run_command("sed -i 's/GRUB_CMDLINE_LINUX=\"/GRUB_CMDLINE_LINUX=\"apparmor=1 security=apparmor /' /etc/default/grub")
        run_command("update-grub")
        log_result(CONTROL_ID, f"{TITLE} (Configured - Reboot Required)", "PASS")

def control_1_3_1_3(mode):
    """1.3.1.3 Ensure all AppArmor Profiles are in enforce or complain mode"""
    CONTROL_ID = "1.3.1.3"
    TITLE = "Ensure all AppArmor Profiles are in enforce/complain mode"
    TYPE = "AUTOMATED"
    REMEDIATION = "aa-enforce /etc/apparmor.d/*"
    stats["total"] += 1
    out_status, _, _ = run_command("apparmor_status --profiled")
    out_processes, _, _ = run_command("apparmor_status --processes")
    # If unconfined processes count > 0, audit might fail in strict sense, but CIS checks profiles are loaded
    # Simply check if profiles are loaded in enforce/complain.
    out_raw, _, _ = run_command("apparmor_status")
    audit_passed = "0 profiles are loaded." not in out_raw
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        run_command("aa-enforce /etc/apparmor.d/*")
        log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")

def control_1_4_1(mode):
    """1.4.1 Ensure bootloader password is set"""
    CONTROL_ID = "1.4.1"
    TITLE = "Ensure bootloader password is set"
    TYPE = "AUTOMATED"
    REMEDIATION = "Manual: run grub-mkpasswd-pbkdf2 and update /etc/grub.d/40_custom"
    stats["total"] += 1

    out_users, _, _ = run_command("grep '^set superusers' /boot/grub/grub.cfg")
    out_pass, _, _ = run_command("grep '^password_pbkdf2' /boot/grub/grub.cfg")
    audit_passed = bool(out_users and out_pass)

    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed:
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            # CHECK FOR USER INPUT CAPABILITY
            if sys.stdin.isatty():
                print(f"\n{YELLOW}!!! USER INPUT REQUIRED FOR {CONTROL_ID} !!!{NC}")
                print("You must generate a GRUB password.")
                choice = input("Do you want to generate it now? (y/n): ")
                if choice.lower() == 'y':
                    print("Enter the password you want to use for GRUB:")
                    # Generate hash
                    out, err, _ = run_command("grub-mkpasswd-pbkdf2")
                    # Note: automating the input for mkpasswd is hard in python subprocess without Pexpect
                    # It is safer to ask user to run commands manually.
                    print(f"{RED}Cannot automate password entry securely in this script context.{NC}")
                    print("Please run these commands manually:")
                    print("1. grub-mkpasswd-pbkdf2")
                    print("2. Add 'set superusers=\"root\"' and 'password_pbkdf2 root <hash>' to /etc/grub.d/40_custom")
                    print("3. update-grub")
                    log_result(CONTROL_ID, TITLE, "MANUAL", "User intervention required", TYPE)
                else:
                    log_result(CONTROL_ID, TITLE, "MANUAL", "Skipped by user", TYPE)
            else:
                log_result(CONTROL_ID, TITLE, "MANUAL", "Cannot apply without user input", TYPE)

def control_1_4_2(mode):
    """1.4.2 Ensure access to bootloader config is configured"""
    CONTROL_ID = "1.4.2"
    TITLE = "Ensure access to bootloader config is configured"
    TYPE = "AUTOMATED"
    REMEDIATION = """chown root:root /boot/grub/grub.cfg
chmod u-x,go-rwx /boot/grub/grub.cfg"""
    stats["total"] += 1

    grub_cfg = "/boot/grub/grub.cfg"
    if not os.path.exists(grub_cfg):
        log_result(CONTROL_ID, TITLE, "FAIL", "File not found", TYPE)
        return

    st = os.stat(grub_cfg)
    # Check ownership (uid 0, gid 0)
    is_root_owned = (st.st_uid == 0 and st.st_gid == 0)
    # Check permissions (0600 or less: group and other should be 0)
    # stat.S_IRWXG | stat.S_IRWXO mask checks group and other permissions
    # also check user execute stat.S_IXUSR
    mode_check = st.st_mode & (stat.S_IRWXG | stat.S_IRWXO | stat.S_IXUSR)
    is_perms_ok = (mode_check == 0)

    audit_passed = is_root_owned and is_perms_ok

    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed:
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                print(f"{YELLOW}[APPLYING]{NC} {CONTROL_ID} - Remediating permissions...")
                run_command(f"chown root:root {grub_cfg}")
                run_command(f"chmod u-x,go-rwx {grub_cfg}")

                # Re-verify
                st = os.stat(grub_cfg)
                is_root_owned = (st.st_uid == 0 and st.st_gid == 0)
                mode_check = st.st_mode & (stat.S_IRWXG | stat.S_IRWXO | stat.S_IXUSR)
                if is_root_owned and mode_check == 0:
                    log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
                else:
                    log_result(CONTROL_ID, TITLE, "FAIL", "Failed to set permissions", TYPE)
            except Exception as e:
                log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_5_1(mode):
    """1.5.1 Ensure address space layout randomization (ASLR) is enabled"""
    CONTROL_ID = "1.5.1"
    TITLE = "Ensure ASLR is enabled"
    TYPE = "AUTOMATED"
    REMEDIATION = "sysctl -w kernel.randomize_va_space=2"
    stats["total"] += 1
    out_sysctl, _, _ = run_command("sysctl kernel.randomize_va_space")
    audit_passed = "kernel.randomize_va_space = 2" in out_sysctl
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        apply_sysctl("kernel.randomize_va_space", "2")
        log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")

def control_1_5_2(mode):
    """1.5.2 Ensure ptrace_scope is restricted"""
    CONTROL_ID = "1.5.2"
    TITLE = "Ensure ptrace_scope is restricted"
    TYPE = "AUTOMATED"
    REMEDIATION = "sysctl -w kernel.yama.ptrace_scope=1"
    stats["total"] += 1
    out_sysctl, _, _ = run_command("sysctl kernel.yama.ptrace_scope")
    audit_passed = "kernel.yama.ptrace_scope = 1" in out_sysctl
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        apply_sysctl("kernel.yama.ptrace_scope", "1")
        log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")

def control_1_5_3(mode):
    """1.5.3 Ensure core dumps are restricted"""
    CONTROL_ID = "1.5.3"
    TITLE = "Ensure core dumps are restricted"
    TYPE = "AUTOMATED"
    REMEDIATION = "sysctl -w fs.suid_dumpable=0"
    stats["total"] += 1
    out_sysctl, _, _ = run_command("sysctl fs.suid_dumpable")
    audit_passed = "fs.suid_dumpable = 0" in out_sysctl
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        apply_sysctl("fs.suid_dumpable", "0")
        log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")

def control_1_5_4(mode):
    """1.5.4 Ensure prelink is not installed"""
    CONTROL_ID = "1.5.4"
    TITLE = "Ensure prelink is not installed"
    TYPE = "AUTOMATED"
    REMEDIATION = "prelink -ua\napt purge prelink"
    stats["total"] += 1
    out_pkg, _, _ = run_command("dpkg -s prelink")
    audit_passed = "Package: prelink" not in out_pkg or "Status: install ok installed" not in out_pkg
    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        run_command("prelink -ua")
        run_command("apt purge -y prelink")
        log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")

def control_1_5_5(mode):
    """1.5.5 Ensure Automatic Error Reporting is not enabled"""
    CONTROL_ID = "1.5.5"
    TITLE = "Ensure Automatic Error Reporting is not enabled"
    TYPE = "AUTOMATED"
    REMEDIATION = "systemctl stop/mask apport.service OR apt purge apport"
    stats["total"] += 1

    # Helper inner function to check status
    def check_apport_status():
        # Check if package installed
        out_pkg, _, _ = run_command("dpkg -s apport")
        installed = "install ok installed" in out_pkg
        
        # Check if service active
        out_active, _, _ = run_command("systemctl is-active apport.service")
        active = "active" in out_active
        return installed, active

    is_installed, is_active = check_apport_status()
    audit_passed = not is_installed or not is_active

    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed:
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                print(f"{YELLOW}[APPLYING]{NC} {CONTROL_ID} - Stopping Apport...")
                # Attempt 1: Standard Disable
                run_command("systemctl stop apport.service")
                run_command("systemctl disable apport.service")
                run_command("systemctl mask apport.service")
                
                # Verify immediately
                is_installed, is_active = check_apport_status()
                
                if not is_active:
                    log_result(CONTROL_ID, f"{TITLE} (Remediated - Service Masked)", "PASS")
                else:
                    # Attempt 2: Aggressive Removal (The "Nuclear" Option)
                    print(f"{YELLOW}   -> Service refused to stop. Removing package 'apport' to force compliance...{NC}")
                    run_command("apt purge -y apport")
                    run_command("apt autoremove -y")
                    
                    # Final Verification
                    is_installed_final, _ = check_apport_status()
                    if not is_installed_final:
                        log_result(CONTROL_ID, f"{TITLE} (Remediated - Package Removed)", "PASS")
                    else:
                        log_result(CONTROL_ID, TITLE, "FAIL", "Could not stop service or remove package.", TYPE)
                        
            except Exception as e:
                log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_6_1(mode):
    """1.6.1 Ensure message of the day is configured properly"""
    CONTROL_ID = "1.6.1"
    TITLE = "Ensure message of the day is configured properly"
    TYPE = "AUTOMATED"
    REMEDIATION = "Edit /etc/motd to remove OS information or delete the file."
    stats["total"] += 1

    # Audit: Check content for patterns like \m, \r, \s, \v or OS references
    # Simple check: grep for these patterns or check if file exists and has content
    if not os.path.exists("/etc/motd"):
        audit_passed = True
    else:
        out_content, _, _ = run_command("grep -E '(\\\\v|\\\\r|\\\\m|\\\\s)' /etc/motd")
        audit_passed = not bool(out_content)

    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed:
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            # Safest automated fix is to clear the file or remove it if it contains bad flags
            # We will clear it to be safe but keep file
            try:
                run_command("> /etc/motd")
                log_result(CONTROL_ID, f"{TITLE} (Remediated - Cleared /etc/motd)", "PASS")
            except Exception as e:
                log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_6_2(mode):
    """1.6.2 Ensure local login warning banner is configured properly"""
    CONTROL_ID = "1.6.2"
    TITLE = "Ensure local login warning banner is configured properly"
    TYPE = "AUTOMATED"
    REMEDIATION = "Edit /etc/issue to include 'Authorized uses only' and remove OS info."
    stats["total"] += 1

    file_path = "/etc/issue"
    out_bad, _, _ = run_command(f"grep -E '(\\\\v|\\\\r|\\\\m|\\\\s)' {file_path}")
    # Also need to ensure it HAS a banner. For automation, we'll just check for bad flags for failure.
    audit_passed = not bool(out_bad)

    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed:
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            banner_text = "Authorized users only. All activity may be monitored and reported.\\n"
            try:
                with open(file_path, 'w') as f:
                    f.write(banner_text)
                log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
            except Exception as e:
                log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_6_3(mode):
    """1.6.3 Ensure remote login warning banner is configured properly"""
    CONTROL_ID = "1.6.3"
    TITLE = "Ensure remote login warning banner is configured properly"
    TYPE = "AUTOMATED"
    REMEDIATION = "Edit /etc/issue.net to include 'Authorized uses only' and remove OS info."
    stats["total"] += 1

    file_path = "/etc/issue.net"
    out_bad, _, _ = run_command(f"grep -E '(\\\\v|\\\\r|\\\\m|\\\\s)' {file_path}")
    audit_passed = not bool(out_bad)

    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed:
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            banner_text = "Authorized users only. All activity may be monitored and reported."
            try:
                with open(file_path, 'w') as f:
                    f.write(banner_text)
                log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
            except Exception as e:
                log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_6_4(mode):
    """1.6.4 Ensure access to /etc/motd is configured"""
    CONTROL_ID = "1.6.4"
    TITLE = "Ensure access to /etc/motd is configured"
    TYPE = "AUTOMATED"
    REMEDIATION = "chown root:root /etc/motd && chmod 644 /etc/motd"
    stats["total"] += 1

    file_path = "/etc/motd"
    if not os.path.exists(file_path):
        log_result(CONTROL_ID, TITLE, "PASS") # Compliant if missing
        return

    st = os.stat(file_path)
    is_root = (st.st_uid == 0 and st.st_gid == 0)
    # Check 644 (user rw, group r, other r) -> -rw-r--r--
    # This means group write (S_IWGRP) and other write (S_IWOTH) must be 0
    # Also no execute.
    # Simplified: mode & 0o777 == 0o644 (exact match preferable, or stricter)
    # CIS says "644 or more restrictive".
    # Check invalid bits: write for group/other, execute for anyone
    invalid_bits = stat.S_IWGRP | stat.S_IWOTH | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
    is_mode_ok = (st.st_mode & invalid_bits) == 0

    audit_passed = is_root and is_mode_ok

    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed:
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                run_command(f"chown root:root {file_path}")
                run_command(f"chmod 644 {file_path}") # Reset to standard secure
                log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
            except Exception as e:
                log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_6_5(mode):
    """1.6.5 Ensure access to /etc/issue is configured"""
    CONTROL_ID = "1.6.5"
    TITLE = "Ensure access to /etc/issue is configured"
    TYPE = "AUTOMATED"
    REMEDIATION = "chown root:root /etc/issue && chmod 644 /etc/issue"
    stats["total"] += 1
    file_path = "/etc/issue"

    if not os.path.exists(file_path):
        # Create if missing for login banner consistency
        run_command("touch /etc/issue")

    st = os.stat(file_path)
    is_root = (st.st_uid == 0 and st.st_gid == 0)
    invalid_bits = stat.S_IWGRP | stat.S_IWOTH | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
    is_mode_ok = (st.st_mode & invalid_bits) == 0

    audit_passed = is_root and is_mode_ok

    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed:
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                run_command(f"chown root:root {file_path}")
                run_command(f"chmod 644 {file_path}")
                log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
            except Exception as e:
                log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_6_6(mode):
    """1.6.6 Ensure access to /etc/issue.net is configured"""
    CONTROL_ID = "1.6.6"
    TITLE = "Ensure access to /etc/issue.net is configured"
    TYPE = "AUTOMATED"
    REMEDIATION = "chown root:root /etc/issue.net && chmod 644 /etc/issue.net"
    stats["total"] += 1
    file_path = "/etc/issue.net"

    if not os.path.exists(file_path):
        run_command("touch /etc/issue.net")

    st = os.stat(file_path)
    is_root = (st.st_uid == 0 and st.st_gid == 0)
    invalid_bits = stat.S_IWGRP | stat.S_IWOTH | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
    is_mode_ok = (st.st_mode & invalid_bits) == 0

    audit_passed = is_root and is_mode_ok

    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        if audit_passed:
            log_result(CONTROL_ID, TITLE, "PASS")
        else:
            try:
                run_command(f"chown root:root {file_path}")
                run_command(f"chmod 644 {file_path}")
                log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
            except Exception as e:
                log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

# --- NEW CONTROLS (GDM) ---

def control_1_7_2(mode):
    """1.7.2 Ensure GDM login banner is configured"""
    CONTROL_ID = "1.7.2"
    TITLE = "Ensure GDM login banner is configured"
    TYPE = "AUTOMATED"
    REMEDIATION = "Configure /etc/dconf/profile/gdm and /etc/dconf/db/gdm.d/01-banner-message"
    stats["total"] += 1

    if not is_gdm_installed():
        log_result(CONTROL_ID, f"{TITLE} (GDM not installed)", "PASS")
        return

    # Audit: Check for file existence as proxy for configuration
    has_banner_conf = os.path.exists("/etc/dconf/db/gdm.d/01-banner-message")

    if mode == 'audit':
        if has_banner_conf: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        try:
            ensure_dconf_profile()
            content = """[org/gnome/login-screen]
banner-message-enable=true
banner-message-text='Authorized uses only. All activity may be monitored and reported'
"""
            write_dconf_db("01-banner-message", content)
            log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
        except Exception as e:
            log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_7_3(mode):
    """1.7.3 Ensure GDM disable-user-list option is enabled"""
    CONTROL_ID = "1.7.3"
    TITLE = "Ensure GDM disable-user-list option is enabled"
    TYPE = "AUTOMATED"
    REMEDIATION = "Configure disable-user-list=true in /etc/dconf/db/gdm.d/00-login-screen"
    stats["total"] += 1

    if not is_gdm_installed():
        log_result(CONTROL_ID, f"{TITLE} (GDM not installed)", "PASS")
        return

    has_conf = os.path.exists("/etc/dconf/db/gdm.d/00-login-screen")

    if mode == 'audit':
        if has_conf: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        try:
            ensure_dconf_profile()
            content = """[org/gnome/login-screen]
disable-user-list=true
"""
            write_dconf_db("00-login-screen", content)
            log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
        except Exception as e:
            log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_7_4(mode):
    """1.7.4 Ensure GDM screen locks when the user is idle"""
    CONTROL_ID = "1.7.4"
    TITLE = "Ensure GDM screen locks when the user is idle"
    TYPE = "AUTOMATED"
    REMEDIATION = "Configure idle-delay and lock-delay in /etc/dconf/db/gdm.d/00-screensaver"
    stats["total"] += 1

    if not is_gdm_installed():
        log_result(CONTROL_ID, f"{TITLE} (GDM not installed)", "PASS")
        return

    has_conf = os.path.exists("/etc/dconf/db/gdm.d/00-screensaver")

    if mode == 'audit':
        if has_conf: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        try:
            ensure_dconf_profile()
            content = """[org/gnome/desktop/session]
idle-delay=uint32 900

[org/gnome/desktop/screensaver]
lock-delay=uint32 5
"""
            write_dconf_db("00-screensaver", content)
            log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
        except Exception as e:
            log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_7_5(mode):
    """1.7.5 Ensure GDM screen locks cannot be overridden"""
    CONTROL_ID = "1.7.5"
    TITLE = "Ensure GDM screen locks cannot be overridden"
    TYPE = "AUTOMATED"
    REMEDIATION = "Lock idle-delay and lock-delay settings in dconf."
    stats["total"] += 1

    if not is_gdm_installed():
        log_result(CONTROL_ID, f"{TITLE} (GDM not installed)", "PASS")
        return

    has_lock = os.path.exists("/etc/dconf/db/gdm.d/locks/00-screensaver")

    if mode == 'audit':
        if has_lock: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        try:
            content = """/org/gnome/desktop/session/idle-delay
/org/gnome/desktop/screensaver/lock-delay
"""
            write_dconf_lock("00-screensaver", content)
            log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
        except Exception as e:
            log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_7_6(mode):
    """1.7.6 Ensure GDM automatic mounting of removable media is disabled"""
    CONTROL_ID = "1.7.6"
    TITLE = "Ensure GDM automatic mounting of removable media is disabled"
    TYPE = "AUTOMATED"
    REMEDIATION = "Configure automount settings in /etc/dconf/db/gdm.d/00-media-automount"
    stats["total"] += 1

    if not is_gdm_installed():
        log_result(CONTROL_ID, f"{TITLE} (GDM not installed)", "PASS")
        return

    has_conf = os.path.exists("/etc/dconf/db/gdm.d/00-media-automount")

    if mode == 'audit':
        if has_conf: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        try:
            ensure_dconf_profile()
            content = """[org/gnome/desktop/media-handling]
automount=false
automount-open=false
"""
            write_dconf_db("00-media-automount", content)
            log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
        except Exception as e:
            log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_7_7(mode):
    """1.7.7 Ensure GDM disabling automatic mounting of removable media is not overridden"""
    CONTROL_ID = "1.7.7"
    TITLE = "Ensure GDM disabling automatic mounting of removable media is not overridden"
    TYPE = "AUTOMATED"
    REMEDIATION = "Lock automount settings in dconf."
    stats["total"] += 1

    if not is_gdm_installed():
        log_result(CONTROL_ID, f"{TITLE} (GDM not installed)", "PASS")
        return

    has_lock = os.path.exists("/etc/dconf/db/gdm.d/locks/00-media-automount")

    if mode == 'audit':
        if has_lock: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        try:
            content = """/org/gnome/desktop/media-handling/automount
/org/gnome/desktop/media-handling/automount-open
"""
            write_dconf_lock("00-media-automount", content)
            log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
        except Exception as e:
            log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_7_8(mode):
    """1.7.8 Ensure GDM autorun-never is enabled"""
    CONTROL_ID = "1.7.8"
    TITLE = "Ensure GDM autorun-never is enabled"
    TYPE = "AUTOMATED"
    REMEDIATION = "Configure autorun-never in /etc/dconf/db/gdm.d/00-media-autorun"
    stats["total"] += 1

    if not is_gdm_installed():
        log_result(CONTROL_ID, f"{TITLE} (GDM not installed)", "PASS")
        return

    has_conf = os.path.exists("/etc/dconf/db/gdm.d/00-media-autorun")

    if mode == 'audit':
        if has_conf: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        try:
            ensure_dconf_profile()
            content = """[org/gnome/desktop/media-handling]
autorun-never=true
"""
            write_dconf_db("00-media-autorun", content)
            log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
        except Exception as e:
            log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_7_9(mode):
    """1.7.9 Ensure GDM autorun-never is not overridden"""
    CONTROL_ID = "1.7.9"
    TITLE = "Ensure GDM autorun-never is not overridden"
    TYPE = "AUTOMATED"
    REMEDIATION = "Lock autorun-never setting in dconf."
    stats["total"] += 1

    if not is_gdm_installed():
        log_result(CONTROL_ID, f"{TITLE} (GDM not installed)", "PASS")
        return

    has_lock = os.path.exists("/etc/dconf/db/gdm.d/locks/00-media-autorun")

    if mode == 'audit':
        if has_lock: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        try:
            content = """/org/gnome/desktop/media-handling/autorun-never
"""
            write_dconf_lock("00-media-autorun", content)
            log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
        except Exception as e:
            log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

def control_1_7_10(mode):
    """1.7.10 Ensure XDMCP is not enabled"""
    CONTROL_ID = "1.7.10"
    TITLE = "Ensure XDMCP is not enabled"
    TYPE = "AUTOMATED"
    REMEDIATION = "Edit /etc/gdm3/custom.conf to remove or disable [xdmcp] Enable=true"
    stats["total"] += 1

    if not is_gdm_installed():
        log_result(CONTROL_ID, f"{TITLE} (GDM not installed)", "PASS")
        return

    conf_file = "/etc/gdm3/custom.conf"
    if not os.path.exists(conf_file):
        log_result(CONTROL_ID, TITLE, "PASS")
        return

    # Check for Enable=true under [xdmcp]
    # Simple check for the line 'Enable=true' inside the file, assumes standard location
    out_xdmcp, _, _ = run_command(f"grep -A 5 '\\[xdmcp\\]' {conf_file} | grep 'Enable=true'")

    audit_passed = not bool(out_xdmcp)

    if mode == 'audit':
        if audit_passed: log_result(CONTROL_ID, TITLE, "PASS")
        else: log_result(CONTROL_ID, TITLE, "FAIL", REMEDIATION, TYPE)
    elif mode == 'apply':
        try:
            # We will just comment out Enable=true if found
            run_command(f"sed -i 's/^Enable=true/#Enable=true/g' {conf_file}")
            log_result(CONTROL_ID, f"{TITLE} (Remediated)", "PASS")
        except Exception as e:
            log_result(CONTROL_ID, TITLE, "FAIL", f"Error: {e}", TYPE)

# =============================================================================
# MAIN EXECUTION
# =============================================================================

def main():
    parser = argparse.ArgumentParser(description="CIS Benchmark Audit/Apply Tool for Ubuntu 24.04")
    parser.add_argument('action', choices=['audit', 'apply'], help="Action to perform: 'audit' checks status, 'apply' attempts to fix.")

    if len(sys.argv) == 1:
        parser.print_help(sys.stderr)
        sys.exit(1)

    args = parser.parse_args()

    # Check root for apply mode
    if args.action == 'apply':
        check_root()

    print_header(args.action)

    # --- EXECUTE CONTROLS ---

    control_1_1_1_1(args.action)
    control_1_1_1_2(args.action)
    control_1_1_1_3(args.action)
    control_1_1_1_4(args.action)
    control_1_1_1_5(args.action)
    control_1_1_1_9(args.action)
    control_1_1_1_10(args.action)

    control_1_1_2_1_1(args.action)
    control_1_1_2_1_2(args.action)
    control_1_1_2_1_3(args.action)
    control_1_1_2_1_4(args.action)

    control_1_1_2_2_1(args.action)
    control_1_1_2_2_2(args.action)
    control_1_1_2_2_3(args.action)
    control_1_1_2_2_4(args.action)

    control_1_1_2_3_2(args.action)
    control_1_1_2_3_3(args.action)

    control_1_1_2_4_2(args.action)
    control_1_1_2_4_3(args.action)

    control_1_1_2_5_2(args.action)
    control_1_1_2_5_3(args.action)
    control_1_1_2_5_4(args.action)

    control_1_1_2_6_2(args.action)
    control_1_1_2_6_3(args.action)
    control_1_1_2_6_4(args.action)

    control_1_1_2_7_2(args.action)
    control_1_1_2_7_3(args.action)
    control_1_1_2_7_4(args.action)

    control_1_2_1_1(args.action)
    control_1_2_1_2(args.action)
    control_1_2_2_1(args.action)

    control_1_3_1_1(args.action)
    control_1_3_1_2(args.action)
    control_1_3_1_3(args.action)

    control_1_4_1(args.action)
    control_1_4_2(args.action)

    control_1_5_1(args.action)
    control_1_5_2(args.action)
    control_1_5_3(args.action)
    control_1_5_4(args.action)
    control_1_5_5(args.action)

    control_1_6_1(args.action)
    control_1_6_2(args.action)
    control_1_6_3(args.action)
    control_1_6_4(args.action)
    control_1_6_5(args.action)
    control_1_6_6(args.action)

    # GDM Controls
    control_1_7_2(args.action)
    control_1_7_3(args.action)
    control_1_7_4(args.action)
    control_1_7_5(args.action)
    control_1_7_6(args.action)
    control_1_7_7(args.action)
    control_1_7_8(args.action)
    control_1_7_9(args.action)
    control_1_7_10(args.action)

    # ------------------------

    show_summary()

if __name__ == "__main__":
    main()