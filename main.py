
from collections import Counter
from pathlib import Path
import csv
# Security detection threshold
THRESHOLD = 5

def generate_report(failed_attempts, failed_ips):
    """Generate a CSV security report."""
    with open("security_report.csv", "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([
            "Type",
            "User/IP",
            "Failed Attempts",
            "Status"
        ])
        for user, count in failed_attempts.items():
            status = "SUSPICIOUS" if count >= THRESHOLD else "NORMAL"
            writer.writerow(["User", user, count, status])
        for ip, count in failed_ips.items():
            status = "SUSPICIOUS" if count >= THRESHOLD else "NORMAL"
            writer.writerow(["IP Address", ip, count, status])
    print("\nCSV security report generated successfully!")
def analyze_logs(filename):
    """Analyze login logs and detect suspicious activity."""
    failed_attempts = Counter()
    failed_ips = Counter()
    successful_logins = 0
    malformed_lines = 0
    try:
        with open(filename, "r") as file:
            for line in file:
                parts = line.strip().split()
                if len(parts) < 5:
                    malformed_lines += 1
                    continue
                event = parts[2]
                ip = parts[3]
                user = parts[4]
                if event == "LOGIN_FAILED":
                    failed_attempts[user] += 1
                    failed_ips[ip] += 1
                elif event == "LOGIN_SUCCESS":
                    successful_logins += 1
    except FileNotFoundError:
        print(f"Error: {filename} not found.")
        return
    # Display security report
    print("\n===== SECURITY LOG REPORT =====")
    print("Successful logins:", successful_logins)
    print("Failed login attempts:", sum(failed_attempts.values()))
    print("Malformed log entries:", malformed_lines)
    # Failed attempts by user
    print("\n===== FAILED ATTEMPTS BY USER =====")
    for user, count in failed_attempts.items():
        print(f"{user}: {count}")
    # User security alerts
    print("\n===== USER SECURITY ALERTS =====")
    suspicious_users = []
    for user, count in failed_attempts.items():
        if count >= THRESHOLD:
            suspicious_users.append(user)
            print(
                f"WARNING: {user} has {count} failed login attempts!"
            )
    if not suspicious_users:
        print("No suspicious users found.")
    # IP address analysis
    print("\n===== IP ADDRESS ANALYSIS =====")
    for ip, count in failed_ips.items():
        print(f"{ip}: {count} failed attempts")
    # Suspicious IP detection
    print("\n===== SUSPICIOUS IP ADDRESSES =====")
    suspicious_ips = []
    for ip, count in failed_ips.items():
        if count >= THRESHOLD:
            suspicious_ips.append(ip)
            print(
                f"WARNING: Suspicious activity detected from {ip}"
            )
    if not suspicious_ips:
        print("No suspicious IP addresses found.")
    # Generate CSV report
    generate_report(failed_attempts, failed_ips)
if __name__ == "__main__":
    analyze_logs("sample_logs.txt")
