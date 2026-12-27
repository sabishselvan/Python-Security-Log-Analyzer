
import matplotlib.pyplot as plt
from main import analyze_logs
def create_dashboard():
    # Get actual results from main.py
    results = analyze_logs("sample_logs.txt")
    if results is None:
        return
    successful = results["successful_logins"]
    failed = results["failed_logins"]
    failed_users = results["failed_attempts"]
    failed_ips = results["failed_ips"]
    suspicious_users = results["suspicious_users"]
    suspicious_ips = results["suspicious_ips"]
    total_alerts = len(suspicious_users) + len(suspicious_ips)
    # Create SOC dashboard
    fig = plt.figure(figsize=(15, 10))
    fig.suptitle(
        "SOC SECURITY MONITORING DASHBOARD",
        fontsize=18,
        fontweight="bold"
    )
    # 1. Login activity pie chart
    ax1 = fig.add_subplot(2, 2, 1)
    if successful + failed > 0:
        ax1.pie(
            [successful, failed],
            labels=["Successful", "Failed"],
            autopct="%1.1f%%",
            startangle=90
        )
    else:
        ax1.text(0.5, 0.5, "No login activity",
                 ha="center", va="center")
    ax1.set_title("Login Activity")
    # 2. Failed attempts by user
    ax2 = fig.add_subplot(2, 2, 2)
    if failed_users:
        ax2.bar(
            list(failed_users.keys()),
            list(failed_users.values())
        )
    else:
        ax2.text(0.5, 0.5, "No failed logins",
                 ha="center", va="center")
    ax2.set_title("Failed Login Attempts by User")
    ax2.set_ylabel("Attempts")
    ax2.tick_params(axis="x", rotation=30)
    # 3. Suspicious IP addresses
    ax3 = fig.add_subplot(2, 2, 3)
    if suspicious_ips:
        ax3.bar(
            list(suspicious_ips.keys()),
            list(suspicious_ips.values())
        )
    else:
        ax3.text(0.5, 0.5, "No suspicious IPs",
                 ha="center", va="center")
    ax3.set_title("Suspicious IP Addresses")
    ax3.set_ylabel("Failed Attempts")
    ax3.tick_params(axis="x", rotation=30)
    # 4. Security summary
    ax4 = fig.add_subplot(2, 2, 4)
    ax4.axis("off")
    summary = (
        f"TOTAL SUCCESSFUL LOGINS: {successful}\n\n"
        f"TOTAL FAILED LOGINS: {failed}\n\n"
        f"SUSPICIOUS USERS: {len(suspicious_users)}\n\n"
        f"SUSPICIOUS IP ADDRESSES: {len(suspicious_ips)}\n\n"
        f"TOTAL SECURITY ALERTS: {total_alerts}"
    )
    ax4.text(
        0.1, 0.5,
        summary,
        fontsize=13,
        verticalalignment="center"
    )
    ax4.set_title("Security Summary")
    plt.tight_layout(rect=[0, 0, 1, 0.95])
    plt.savefig("security_dashboard.png", dpi=150)
    print("\nSOC Dashboard generated successfully!")
    print("Total security alerts:", total_alerts)
    plt.show()
if __name__ == "__main__":
    create_dashboard()
