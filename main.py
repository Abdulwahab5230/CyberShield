
import subprocess
import sys
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

modules = {
    "1": ("Network Analyzer", "network_analyzer.py"),
    "2": ("Security Log Analyzer", "security_log_analyzer.py"),
    "3": ("Password Analyzer", "password_analyzer.py"),
    "4": ("Phishing Detector", "phishing_detector.py"),
    "5": ("Port Scanner", "port_scanner.py"),
    "6": ("Malware Detector", "malware_detector.py"),
    "7": ("File Encryption", "file_encryption.py"),
    "8": ("File Integrity Checker", "file_checker.py")
}

reports = {
    "1": "network_report.txt",
    "2": "security_report.txt",
    "3": "phishing_report.txt",
    "4": "port_scan_report.txt",
    "5": "malware_report.txt"
}


def report_viewer():
    while True:
        print("\n========== REPORT VIEWER ==========")

        for key, filename in reports.items():
            print(f"{key}. {filename}")

        print("6. Back to Main Menu")

        choice = input("\nSelect a report: ").strip()

        if choice == "6":
            break

        if choice in reports:
            filename = reports[choice]
            filepath = os.path.join(BASE_DIR, filename)

            print("\n" + "=" * 50)

            if os.path.exists(filepath):
                try:
                    with open(filepath, "r", encoding="utf-8") as file:
                        content = file.read()

                    if content.strip():
                        print(content)
                    else:
                        print("This report is empty.")

                except OSError as error:
                    print("Unable to open report:", error)
            else:
                print("Report not found:", filename)

            print("=" * 50)

        else:
            print("Invalid choice!")

        input("\nPress Enter to continue...")


def main():
    while True:
        print("\n" + "=" * 50)
        print("                 CYBERSHIELD")
        print("             CYBER SECURITY TOOLKIT")
        print("=" * 50)

        for key, (name, filename) in modules.items():
            print(f"{key}. {name}")

        print("9. Report Viewer")
        print("10. Exit")
        print("=" * 50)

        choice = input("Select an option (1-10): ").strip()

        if choice == "10":
            print("\nThank you for using CyberShield!")
            break

        elif choice == "9":
            report_viewer()

        elif choice in modules:
            name, filename = modules[choice]
            filepath = os.path.join(BASE_DIR, filename)

            if os.path.exists(filepath):
                print(f"\nStarting {name}...")

                try:
                    subprocess.run(
                        [sys.executable, filepath],
                        cwd=BASE_DIR,
                        check=False
                    )
                except OSError as error:
                    print("Error:", error)

            else:
                print("\nModule file not found:", filename)

            input("\nPress Enter to return to Main Menu...")

        else:
            print("\nInvalid choice! Select 1-10.")
            input("Press Enter to continue...")


if __name__ == "__main__":
    main()
