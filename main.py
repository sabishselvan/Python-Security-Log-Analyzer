
from collections import Counter
import csv
THRESHOLD = 5
def analyze_logs(filename):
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
        return None
    suspicious_users = {
        user: count
        for user, count in failed_attempts.items()
        if count >= THRESHOLD
    }
    suspicious_ips = {
        ip: count
        for ip, count in failed_ips.items()
        if count >= THRESHOLD
    }
    print("\n===== SECURITY LOG REPORT =====")
    print("Successful logins:", successful_logins)
    print("Failed login attempts:", sum(failed_attempts.values()))
    print("Malformed entries:", malformed_lines)
    print("\n===== USER SECURITY ALERTS =====")
    if suspicious_users:
        for user, count in suspicious_users.items():
            print(f"WARNING: {user} - {count} failed attempts")
    else:
        print("No suspicious users found.")
    print("\n===== SUSPICIOUS IP ADDRESSES =====")
    if suspicious_ips:
        for ip, count in suspicious_ips.items():
            print(f"WARNING: {ip} - {count} failed attempts")
    else:
        print("No suspicious IP addresses found.")
    # Generate CSV report
    with open("security_report.csv", "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["Type", "User/IP", "Failed Attempts", "Status"])
        for user, count in failed_attempts.items():
            status = "SUSPICIOUS" if count >= THRESHOLD else "NORMAL"
            writer.writerow(["User", user, count, status])
        for ip, count in failed_ips.items():
            status = "SUSPICIOUS" if count >= THRESHOLD else "NORMAL"
            writer.writerow(["IP Address", ip, count, status])
    print("\nSecurity report generated successfully!")
    # Return actual analysis results
    return {
        "successful_logins": successful_logins,
        "failed_logins": sum(failed_attempts.values()),
        "failed_attempts": dict(failed_attempts),
        "failed_ips": dict(failed_ips),
        "suspicious_users": suspicious_users,
        "suspicious_ips": suspicious_ips,
        "malformed_lines": malformed_lines
    }
if __name__ == "__main__":
    analyze_logs("sample_logs.txt")
