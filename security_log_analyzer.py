
import csv
from collections import Counter
from pathlib import Path

print("=" * 50)
print("       CyberShield Security Log Analyzer")
print("=" * 50)

# File paths
BASE_DIR = Path(__file__).parent
log_file = BASE_DIR / "sample_login_logs.csv"
report_file = BASE_DIR / "security_report.txt"

# Detection settings
ALERT_THRESHOLD = 3

# Statistics
failed_ips = Counter()
failed_users = Counter()
successful_logins = 0
failed_logins = 0
alerts = []

# Check log file
if not log_file.exists():
    print("ERROR: Login log file not found!")
    raise SystemExit

try:
    with open(
        log_file, "r", encoding="utf-8-sig", newline=""
    ) as file:

        reader = csv.DictReader(file)

        required_columns = {
            "timestamp", "username",
            "ip_address", "status"
        }

        if not reader.fieldnames:
            raise ValueError("Log file is empty!")

        reader.fieldnames = [
            name.strip().lower()
            for name in reader.fieldnames
        ]

        if not required_columns.issubset(reader.fieldnames):
            raise ValueError("Required columns are missing!")

        # Analyze login records
        for row in reader:

            username = row["username"].strip()
            ip_address = row["ip_address"].strip()
            status = row["status"].strip().upper()
            timestamp = row["timestamp"].strip()

            if status == "FAILED":
                failed_logins += 1
                failed_ips[ip_address] += 1
                failed_users[username] += 1

            elif status == "SUCCESS":
                successful_logins += 1

            else:
                print("Unknown login status:", status)

        # Detect repeated failures
        for ip, count in failed_ips.items():

            if count >= ALERT_THRESHOLD:
                alerts.append(
                    f"WARNING: {ip} has {count} failed login attempts."
                )

        # Display results
        print("\nLOGIN ANALYSIS RESULTS")
        print("-" * 40)

        print("Failed Logins:", failed_logins)
        print("Successful Logins:", successful_logins)

        print("\nFailed Attempts by IP:")

        for ip, count in failed_ips.items():
            print(ip, ":", count)

        print("\nSecurity Alerts:")

        if alerts:
            for alert in alerts:
                print(alert)
        else:
            print("No repeated failed login patterns detected.")

        # Generate report
        with open(
            report_file, "w", encoding="utf-8"
        ) as report:

            report.write("CyberShield Security Report\n")
            report.write("=" * 40 + "\n")

            report.write(
                f"Failed Logins: {failed_logins}\n"
            )

            report.write(
                f"Successful Logins: {successful_logins}\n"
            )

            report.write("\nFailed Attempts by IP:\n")

            for ip, count in failed_ips.items():
                report.write(f"{ip}: {count}\n")

            report.write("\nSecurity Alerts:\n")

            if alerts:
                for alert in alerts:
                    report.write(alert + "\n")
            else:
                report.write("No repeated failures detected.\n")

        print("\nReport generated successfully!")
        print("File:", report_file.name)

        print("\nCyberShield Module 05 Completed!")

except (OSError, ValueError, KeyError, csv.Error) as error:
    print("\nERROR:", error)
