#!/usr/bin/env python3
import os
import sys
import subprocess
import threading
from datetime import datetime

# Constants
aud_dir = os.path.expanduser("~/SECAUDIT")
log = lambda name: os.path.join(aud_dir, name)

# Warn and exit if not root
def check_root():
    if os.geteuid() != 0:
        print("[ERROR] This script must be run as root (sudo). Exiting.")
        sys.exit(1)

def ensure_dir():
    if not os.path.exists(aud_dir):
        os.makedirs(aud_dir)

def log_run(cmd, logfile, shell=False):
    with open(logfile, "w") as f:
        f.write(f"# Command: {' '.join(cmd) if isinstance(cmd, list) else cmd}\n")
        f.write(f"# Started: {datetime.now()}\n\n")
        try:
            proc = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT, shell=shell)
            proc.communicate()
        except Exception as e:
            f.write(f"\n[ERROR] {e}\n")
        f.write(f"\n# Finished: {datetime.now()}\n")

def apt_install(packages):
    subprocess.run(["apt-get", "update"], check=False)
    subprocess.run(["apt-get", "install", "-y"] + packages, check=False)

def run_parallel_scans():
    threads = []
    # ClamAV: update and scan
    def clamav_scan():
        log_run(["freshclam"], log("clamav_freshclam.log"))
        log_run(["clamscan", "-r", "/"], log("clamav_scan.log"))
    # rkhunter
    def rkhunter_scan():
        log_run(["rkhunter", "--update"], log("rkhunter_update.log"))
        log_run(["rkhunter", "-c", "--sk", "--rwo"], log("rkhunter_scan.log"))
    # chkrootkit
    def chkrootkit_scan():
        log_run(["chkrootkit"], log("chkrootkit.log"))
    # lynis
    def lynis_scan():
        log_run(["lynis", "audit", "system"], log("lynis.log"))
    # AIDE
    def aide_scan():
        log_run(["aideinit"], log("aide_init.log"))
        log_run(["aide", "--check"], log("aide_check.log"))
    # Start threads
    for func in [clamav_scan, rkhunter_scan, chkrootkit_scan, lynis_scan, aide_scan]:
        t = threading.Thread(target=func)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()

def run_fail2ban():
    log_run(["systemctl", "enable", "fail2ban"], log("fail2ban_enable.log"))
    log_run(["systemctl", "start", "fail2ban"], log("fail2ban_start.log"))
    log_run(["fail2ban-client", "status"], log("fail2ban_status.log"))

def run_ufw():
    log_run(["ufw", "enable"], log("ufw_enable.log"))
    log_run(["ufw", "status", "verbose"], log("ufw_status.log"))

def run_info_commands():
    info_cmds = [
        (['last'], 'last.log'),
        (['lastb'], 'lastb.log'),
        (['top', '-b', '-n', '1'], 'top.log'),
        (['ss', '-tulnp'], 'ss.log'),
    ]
    for cmd, fname in info_cmds:
        log_run(cmd, log(fname))

def main():
    check_root()
    ensure_dir()
    print(f"[INFO] Logs will be saved in {aud_dir}")
    print("[INFO] Installing/updating security tools...")
    apt_install(["clamav", "clamav-freshclam", "rkhunter", "chkrootkit", "lynis", "aide", "fail2ban", "ufw"])
    print("[INFO] Running virus/rootkit scans in parallel...")
    run_parallel_scans()
    print("[INFO] Configuring Fail2Ban and UFW...")
    run_fail2ban()
    run_ufw()
    print("[INFO] Collecting system info logs...")
    run_info_commands()
    print(f"[DONE] All logs are in {aud_dir}")

if __name__ == "__main__":
    main()
