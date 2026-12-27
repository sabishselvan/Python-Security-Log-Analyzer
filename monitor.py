
import time
from collections import Counter
from pathlib import Path
from datetime import datetime
LOG_FILE = Path("sample_logs.txt")
ALERT_FILE = Path("security_alerts.txt")
THRESHOLD = 5
CHECK_INTERVAL = 2
failed_users = Counter()
failed_ips = Counter()
alerted_users = set()
alerted_ips = set()
def process_log(line):
    parts = line.strip().split()
    if len(parts) < 5:
        return
    event = parts[2]
    ip = parts[3]
    user = parts[4]
    if event == "LOGIN_SUCCESS":
        print(f"[SUCCESS] Login successful: {user}")
    elif event == "LOGIN_FAILED":
        failed_users[user] += 1
        failed_ips[ip] += 1
        print(
            f"[FAILED] User: {user} | "
            f"IP: {ip} | "
            f"Attempts: {failed_users[user]}"
        )
        if failed_users[user] >= THRESHOLD:
            if user not in alerted_users:
                alert(
                    "USER",
                    user,
                    failed_users[user]
                )
                alerted_users.add(user)
        if failed_ips[ip] >= THRESHOLD:
            if ip not in alerted_ips:
                alert(
                    "IP ADDRESS",
                    ip,
                    failed_ips[ip]
                )
                alerted_ips.add(ip)
def alert(alert_type, value, count):
    message = (
        f"[HIGH ALERT] {alert_type}: {value} | "
        f"Failed attempts: {count}"
    )
    print("\n" + "!" * 60)
    print(message)
    print("!" * 60 + "\n")
    with open(ALERT_FILE, "a") as file:
        file.write(
            f"{datetime.now()} - {message}\n"
        )
def load_existing_logs(file):
    """Build counters from existing logs without replaying alerts."""
    for line in file:
        parts = line.strip().split()
        if len(parts) < 5:
            continue
        event = parts[2]
        ip = parts[3]
        user = parts[4]
        if event == "LOGIN_FAILED":
            failed_users[user] += 1
            failed_ips[ip] += 1
    # Avoid repeating alerts for existing suspicious entries
    alerted_users.update(
        user for user, count in failed_users.items()
        if count >= THRESHOLD
    )
    alerted_ips.update(
        ip for ip, count in failed_ips.items()
        if count >= THRESHOLD
    )
def monitor_logs():
    if not LOG_FILE.exists():
        print("Error: sample_logs.txt not found.")
        return
    print("=" * 50)
    print(" REAL-TIME SECURITY LOG MONITOR")
    print("=" * 50)
    with open(LOG_FILE, "r") as file:
        load_existing_logs(file)
        print("\nMonitoring new log entries...")
        print("Press CTRL+C to stop.\n")
        while True:
            line = file.readline()
            if line:
                process_log(line)
            else:
                time.sleep(CHECK_INTERVAL)
if __name__ == "__main__":
    try:
        monitor_logs()
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")
