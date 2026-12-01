
import socket
from datetime import datetime

print("=" * 50)
print("       CyberShield Port Scanner")
print("=" * 50)

# Scan only your own computer
target = "127.0.0.1"

# Selected common ports
ports = [22, 80, 443, 3306, 8000, 8080]

open_ports = []
closed_ports = []

print("\nTarget:", target)
print("Starting scan...\n")

for port in ports:

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1)

    try:
        result = sock.connect_ex((target, port))

        if result == 0:
            status = "OPEN"
            open_ports.append(port)

        else:
            status = "CLOSED"
            closed_ports.append(port)

        print("Port:", port, "| Status:", status)

    except OSError as error:
        print("Error:", error)

    finally:
        sock.close()

# Generate report
report_file = "port_scan_report.txt"

with open(report_file, "w", encoding="utf-8") as report:

    report.write("CyberShield Port Scan Report\n")
    report.write("=" * 40 + "\n")

    report.write("Target: " + target + "\n")
    report.write("Scan Date: " + str(datetime.now()) + "\n")

    report.write("\nOpen Ports:\n")

    if open_ports:
        for port in open_ports:
            report.write(str(port) + "\n")
    else:
        report.write("No open ports found.\n")

    report.write("\nClosed Ports:\n")

    for port in closed_ports:
        report.write(str(port) + "\n")

    report.write("\nTotal Ports Checked: " + str(len(ports)))

print("\n" + "=" * 50)
print("SCAN SUMMARY")
print("=" * 50)

print("Total Ports:", len(ports))
print("Open Ports:", len(open_ports))
print("Closed Ports:", len(closed_ports))

print("\nReport generated successfully!")
print("File:", report_file)

print("\nCyberShield Module 08 Completed!")
