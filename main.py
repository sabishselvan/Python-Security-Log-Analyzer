from collections import Counter

def analyze_logs(filename):
    failed_attempts = Counter()
    successful_logins = 0

    with open(filename, "r") as file:
        for line in file:
            if "LOGIN_FAILED" in line:
                user = line.strip().split()[-1]
                failed_attempts[user] += 1

            elif "LOGIN_SUCCESS" in line:
                successful_logins += 1

    print("===== SECURITY LOG REPORT =====")
    print("Successful logins:", successful_logins)
    print("Failed login attempts:", sum(failed_attempts.values()))

    print("\nFailed attempts by user:")

    for user, count in failed_attempts.items():
        print(user, ":", count)

    print("\nSuspicious activity:")

    for user, count in failed_attempts.items():
        if count >= 3:
            print(user, "has repeated failed login attempts!")
    print("\n===== SECURITY ALERTS =====")

    for user, count in failed_attempts.items():
      if count >= 3:
        print(f"WARNING: {user} has {count} failed login attempts!")
      else:
        print(f"INFO: {user} activity is normal.")
analyze_logs("sample_logs.txt")
