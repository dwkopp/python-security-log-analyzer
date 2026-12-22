
import os
import csv
import ipaddress


# Collect and validate the alert threshold
def get_threshold():
    while True:
        try:
            threshold = int(input("Enter failed login alert threshold: "))

            if threshold <= 0:
                print("Please enter a positive number.")
                continue

            return threshold

        except ValueError:
            print("Invalid input. Please enter a whole number.")


# Read and analyze security logs
def analyze_logs(filename):
    failed_logins = {}
    total_attempts = 0
    successful_attempts = 0
    failed_attempts = 0
    invalid_entries = 0

    with open(filename, "r") as file:
        for line in file:
            parts = line.split()

            # Validate log format
            if len(parts) != 2:
                invalid_entries += 1
                continue

            ip = parts[0]
            status = parts[1]

            # Validate IP address
            try:
                ipaddress.ip_address(ip)

            except ValueError:
                invalid_entries += 1
                continue

            # Validate login status
            if status not in ["success", "failed"]:
                invalid_entries += 1
                continue

            total_attempts += 1

            # Track failed and successful logins
            if status == "failed":
                failed_attempts += 1

                if ip in failed_logins:
                    failed_logins[ip] += 1

                else:
                    failed_logins[ip] = 1

            elif status == "success":
                successful_attempts += 1

    return total_attempts, successful_attempts, failed_attempts, invalid_entries, failed_logins


# Detect potentially suspicious IP addresses
def detect_alerts(failed_logins, threshold):
    alerts = {}

    for ip, count in failed_logins.items():
        if count >= threshold:
            alerts[ip] = count

    return alerts


# Display security statistics and alerts
def display_report(total_attempts, successful_attempts,
                   failed_attempts, invalid_entries,
                   failed_logins, threshold):

    if total_attempts > 0:
        failure_rate = (failed_attempts / total_attempts) * 100

    else:
        failure_rate = 0

    print("\n===== SECURITY LOG REPORT =====")

    print(f"Total login attempts: {total_attempts}")
    print(f"Successful logins: {successful_attempts}")
    print(f"Failed logins: {failed_attempts}")
    print(f"Invalid log entries: {invalid_entries}")
    print(f"Failure rate: {failure_rate:.2f}%")

    print("\n===== SECURITY ALERTS =====")

    alerts = detect_alerts(failed_logins, threshold)

    for ip, count in alerts.items():
        print(f"ALERT: {ip} has {count} failed login attempts")

    print(f"\nTotal alerts: {len(alerts)}")


# Export security findings to a CSV file
def export_report(failed_logins, threshold):

    with open("security_report.csv", "w", newline="") as report:
        writer = csv.writer(report)

        writer.writerow(["IP Address", "Failed Attempts", "Alert Status"])

        for ip, count in failed_logins.items():
            if count >= threshold:
                alert_status = "ALERT"

            else:
                alert_status = "Below Threshold"

            writer.writerow([ip, count, alert_status])

    print("\nSecurity report exported successfully.")


# Main program
def main():
    filename = "logs.txt"

    if not os.path.isfile(filename):
        print("Error: Log file not found.")
        return

    threshold = get_threshold()

    total_attempts, successful_attempts, failed_attempts, invalid_entries, failed_logins = analyze_logs(filename)

    display_report(total_attempts, successful_attempts,
                   failed_attempts, invalid_entries,
                   failed_logins, threshold)

    export_report(failed_logins, threshold)


# Program entry point
if __name__ == "__main__":
    main()

