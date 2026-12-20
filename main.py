
from collections import Counter
from io import StringIO
import csv

def generate_report(failed_attempts, failed_ips):
    """Generate a CSV report of failed login activity."""

    with open("security_report.csv", "w", newline="") as file:
        writer = csv.writer(file)

        writer.writerow(["Type", "User/IP", "Failed Attempts"])

        for user, count in failed_attempts.items():
            writer.writerow(["User", user, count])

        for ip, count in failed_ips.items():
            writer.writerow(["IP Address", ip, count])

    print("\nCSV security report generated successfully!")


def analyze_logs(log_data):
    """Analyze login logs and identify suspicious activity."""

    failed_attempts = Counter()
    failed_ips = Counter()
    successful_logins = 0

    for line in StringIO(log_data):
        parts = line.strip().split()

        if len(parts) < 5:
            continue

        event = parts[2]
        ip = parts[3]
        user = parts[4]

        if event == "LOGIN_FAILED":
            failed_attempts[user] += 1
            failed_ips[ip] += 1

        elif event == "LOGIN_SUCCESS":
            successful_logins += 1

    print("===== SECURITY LOG REPORT =====")
    print("Successful logins:", successful_logins)
    print("Failed login attempts:", sum(failed_attempts.values()))

    print("\n===== FAILED ATTEMPTS BY USER =====")
    for user, count in failed_attempts.items():
        print(user, ":", count)

    print("\n===== SECURITY ALERTS =====")
    suspicious_users = []

    for user, count in failed_attempts.items():
        if count >= 3:
            suspicious_users.append(user)
            print(f"WARNING: {user} has {count} failed login attempts!")
        else:
            print(f"INFO: {user} activity is normal.")

    print("\n===== IP ADDRESS ANALYSIS =====")
    for ip, count in failed_ips.items():
        print(ip, ":", count, "failed attempts")

    print("\n===== SUSPICIOUS IP ADDRESSES =====")
    suspicious_ips = []

    for ip, count in failed_ips.items():
        if count >= 3:
            suspicious_ips.append(ip)
            print(f"WARNING: Suspicious activity detected from {ip}")

    if not suspicious_ips:
        print("No suspicious IP addresses found.")

    generate_report(failed_attempts, failed_ips)


if __name__ == "__main__":
    analyze_logs(sample_logs)
