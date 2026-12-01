
import csv
import re
import os

print("=" * 55)
print("       CyberShield Phishing Email Detector")
print("=" * 55)

# File paths
csv_file = "sample_emails.csv"
report_file = "phishing_report.txt"

# Suspicious words and phrases
suspicious_words = [
    "urgent",
    "verify your password",
    "account suspension",
    "free prize",
    "claim your prize",
    "click here",
    "login details",
    "update your billing",
    "payment failed",
    "immediately"
]

# Check if input file exists
if not os.path.exists(csv_file):
    print("ERROR: CSV file not found!")
    raise SystemExit

results = []
safe_count = 0
suspicious_count = 0
high_risk_count = 0

try:
    with open(csv_file, "r", encoding="utf-8-sig",
              newline="") as file:

        reader = csv.DictReader(file)

        required_columns = {
            "email_id", "sender", "subject", "message"
        }

        if not reader.fieldnames or not required_columns.issubset(
                set(reader.fieldnames)):
            print("ERROR: Required columns are missing!")
            raise SystemExit

        for row in reader:

            email_id = row["email_id"]
            sender = row["sender"]
            subject = row["subject"]
            message = row["message"]

            # Combine email content
            content = (subject + " " + message).lower()

            score = 0
            reasons = []

            # Check suspicious words
            for word in suspicious_words:
                if word in content:
                    score += 2
                    reasons.append("Suspicious phrase: " + word)

            # Check for links
            urls = re.findall(r"https?://\S+|www\.\S+", content)

            if urls:
                score += 2
                reasons.append("Contains a link")

            # Check for urgency
            if "urgent" in content or "immediately" in content:
                score += 2
                reasons.append("Uses urgent language")

            # Classify email
            if score >= 8:
                status = "HIGH RISK"
                high_risk_count += 1

            elif score >= 3:
                status = "SUSPICIOUS"
                suspicious_count += 1

            else:
                status = "SAFE"
                safe_count += 1

            # Save result
            results.append({
                "email_id": email_id,
                "sender": sender,
                "subject": subject,
                "score": score,
                "status": status,
                "reasons": reasons
            })

            print("\nEmail ID:", email_id)
            print("Sender:", sender)
            print("Subject:", subject)
            print("Risk Score:", score)
            print("Status:", status)

            if reasons:
                print("Reasons:")
                for reason in reasons:
                    print("-", reason)
            else:
                print("No suspicious indicators found.")

    # Generate security report
    with open(report_file, "w", encoding="utf-8") as report:

        report.write("CyberShield Phishing Detection Report\n")
        report.write("=" * 50 + "\n\n")

        report.write("Total Emails: " + str(len(results)) + "\n")
        report.write("Safe Emails: " + str(safe_count) + "\n")
        report.write("Suspicious Emails: " + str(suspicious_count) + "\n")
        report.write("High Risk Emails: " + str(high_risk_count) + "\n")

        report.write("\nDetailed Email Analysis\n")
        report.write("=" * 50 + "\n")

        for result in results:

            report.write("\nEmail ID: " + result["email_id"] + "\n")
            report.write("Sender: " + result["sender"] + "\n")
            report.write("Subject: " + result["subject"] + "\n")
            report.write("Risk Score: " + str(result["score"]) + "\n")
            report.write("Status: " + result["status"] + "\n")

            report.write("Reasons:\n")

            if result["reasons"]:
                for reason in result["reasons"]:
                    report.write("- " + reason + "\n")
            else:
                report.write("- No suspicious indicators found.\n")

    print("\n" + "=" * 55)
    print("PHISHING ANALYSIS SUMMARY")
    print("=" * 55)

    print("Total Emails:", len(results))
    print("Safe Emails:", safe_count)
    print("Suspicious Emails:", suspicious_count)
    print("High Risk Emails:", high_risk_count)

    print("\nReport generated successfully!")
    print("File:", report_file)

    print("\nCyberShield Module 07 Completed!")

except (OSError, csv.Error, KeyError) as error:
    print("\nERROR:", error)
