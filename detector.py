import re
import time
import subprocess
import ipaddress
import select
from collections import defaultdict, deque
from datetime import datetime
from config import LOG_FILE, FAILURE_THRESHOLD, TIME_WINDOW, AUTO_BLOCK
from database import init_database, add_event
from firewall import block_ip
from health import update_heartbeat

failures = defaultdict(deque)
alerted_ips = set()
failed_pattern = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port \d+")
success_pattern = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+) port \d+")

def log_event(level, message):
    print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] [{level}] {message}", flush=True)

def process_line(line):
    failed_match = failed_pattern.search(line)
    success_match = success_pattern.search(line)
    if failed_match:
        username, ip = failed_match.groups()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return
        now = time.monotonic()
        attempts = failures[ip]
        while attempts and now - attempts[0] > TIME_WINDOW:
            attempts.popleft()
        if len(attempts) < FAILURE_THRESHOLD:
            alerted_ips.discard(ip)
        attempts.append(now)
        count = len(attempts)
        add_event("FAILED", ip, username, count, "Failed SSH authentication", "Logged")
        log_event("FAILED", f"IP: {ip} | User: {username} | Attempts: {count}/{FAILURE_THRESHOLD}")
        if count >= FAILURE_THRESHOLD and ip not in alerted_ips:
            alerted_ips.add(ip)
            add_event("ALERT", ip, username, count, "SSH brute-force detected", "Alert generated")
            log_event("ALERT", f"SSH brute-force detected from {ip} | {count} failures within {TIME_WINDOW} seconds")
            if AUTO_BLOCK:
                start = time.monotonic()
                success, message = block_ip(ip, f"{count} failed SSH logins within {TIME_WINDOW} seconds")
                elapsed = time.monotonic() - start
                log_event("BLOCK" if success else "WARNING",
                          f"{message} | Response time: {elapsed:.3f}s" if success else message)
    elif success_match:
        username, ip = success_match.groups()
        add_event("SUCCESS", ip, username, 0, "Successful SSH authentication", "Allowed")
        log_event("SUCCESS", f"Successful SSH login | IP: {ip} | User: {username}")

def monitor_logs():
    print("=" * 60)
    print("SSH GUARD - BRUTE-FORCE DETECTION ENGINE")
    print(f"Monitoring: {LOG_FILE}")
    print(f"Threshold: {FAILURE_THRESHOLD} failed attempts")
    print(f"Time window: {TIME_WINDOW} seconds")
    print("Mode: Detection + Automated Response" if AUTO_BLOCK else "Mode: Detection only")
    print("Database: SQLite enabled", flush=True)
    process = subprocess.Popen(["tail", "-n", "0", "-F", LOG_FILE], stdout=subprocess.PIPE, bufsize=0)
    try:
        while process.poll() is None:
            update_heartbeat()
            ready, _, _ = select.select([process.stdout], [], [], 2)
            if ready:
                line = process.stdout.readline()
                if not line:
                    break
                process_line(line.decode("utf-8", errors="replace"))
    except KeyboardInterrupt:
        log_event("INFO", "Monitoring stopped.")
    finally:
        process.terminate()
        process.wait()

if __name__ == "__main__":
    init_database()
    monitor_logs()
