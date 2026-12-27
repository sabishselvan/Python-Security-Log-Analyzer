
import matplotlib.pyplot as plt
from main import analyze_logs
def create_dashboard():
    # Get actual results from main.py
    results = analyze_logs("sample_logs.txt")
    if results is None:
        return
    # Extract actual data
    successful = results["successful_logins"]
    failed = results["failed_logins"]
    failed_users = results["failed_attempts"]
    failed_ips = results["failed_ips"]
    suspicious_ips = results["suspicious_ips"]
    # Create dashboard
    fig, axes = plt.subplots(1, 3, figsize=(16, 5))
    # Login activity
    axes[0].bar(
        ["Successful", "Failed"],
        [successful, failed]
    )
    axes[0].set_title("Login Activity")
    axes[0].set_ylabel("Number of Logins")
    # Failed attempts by user
    if failed_users:
        axes[1].bar(
            list(failed_users.keys()),
            list(failed_users.values())
        )
    else:
        axes[1].text(0.5, 0.5, "No failed logins",
                     ha="center", va="center")
    axes[1].set_title("Failed Attempts by User")
    axes[1].set_ylabel("Attempts")
    axes[1].tick_params(axis="x", rotation=30)
    # Failed attempts by IP
    if failed_ips:
        axes[2].bar(
            list(failed_ips.keys()),
            list(failed_ips.values())
        )
    else:
        axes[2].text(0.5, 0.5, "No failed logins",
                     ha="center", va="center")
    axes[2].set_title("Failed Attempts by IP")
    axes[2].set_ylabel("Attempts")
    axes[2].tick_params(axis="x", rotation=30)

    fig.suptitle(
        f"Cybersecurity Dashboard | "
        f"Suspicious IPs: {len(suspicious_ips)}"
    )

    plt.tight_layout()

    plt.savefig("security_dashboard.png", dpi=150)

    print("\nDashboard generated: security_dashboard.png")

    plt.show()

if __name__ == "__main__":
    create_dashboard()
