import subprocess
import ipaddress
from datetime import datetime
from contextlib import closing
from config import SSH_PORT, NETWORK_INTERFACE, LAB_NETWORK, BLOCKABLE_IPS
from database import get_connection, add_event

def is_blocked(ip):
    with closing(get_connection()) as conn:
        row = conn.execute("SELECT active FROM blocked_ips WHERE ip = ?", (ip,)).fetchone()
    return row is not None and row["active"] == 1

def validate_ip(ip):
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(LAB_NETWORK) and ip in BLOCKABLE_IPS
    except ValueError:
        return False

def firewall_rule(ip):
    return ["deny", "in", "on", NETWORK_INTERFACE, "from", ip,
            "to", "any", "port", str(SSH_PORT), "proto", "tcp"]

def block_ip(ip, reason="SSH brute-force detected"):
    if not validate_ip(ip):
        return False, "Source outside authorized blocking scope"
    if is_blocked(ip):
        return True, "IP already blocked"
    result = subprocess.run(["ufw", "insert", "1"] + firewall_rule(ip),
                            capture_output=True, text=True)
    if result.returncode:
        error = result.stderr.strip() or result.stdout.strip()
        add_event("ERROR", ip, message=error, action="Block failed")
        return False, error
    with closing(get_connection()) as conn, conn:
        conn.execute("""INSERT INTO blocked_ips (ip,blocked_at,reason,active,unblocked_at)
            VALUES (?,?,?,1,NULL) ON CONFLICT(ip) DO UPDATE SET
            blocked_at=excluded.blocked_at, reason=excluded.reason, active=1, unblocked_at=NULL""",
            (ip, datetime.now().isoformat(timespec="seconds"), reason))
    add_event("BLOCK", ip, message=reason, action="UFW block applied")
    return True, f"IP {ip} blocked successfully"

def unblock_ip(ip):
    if not validate_ip(ip):
        return False, "Invalid or unauthorized IP address"
    if not is_blocked(ip):
        return False, "IP not marked as blocked"
    result = subprocess.run(["ufw", "--force", "delete"] + firewall_rule(ip),
                            capture_output=True, text=True)
    if result.returncode:
        return False, result.stderr.strip() or result.stdout.strip()
    with closing(get_connection()) as conn, conn:
        conn.execute("UPDATE blocked_ips SET active=0, unblocked_at=? WHERE ip=?",
                     (datetime.now().isoformat(timespec="seconds"), ip))
    add_event("UNBLOCK", ip, message="SSH access restored", action="UFW rule removed")
    return True, f"IP {ip} unblocked successfully"
