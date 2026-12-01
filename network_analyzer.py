
import csv
from collections import Counter
from pathlib import Path

print("=" * 50)
print("       CyberShield - Network Traffic Analyzer")
print("=" * 50)

# File paths
BASE_DIR = Path(__file__).parent
csv_file = BASE_DIR / "sample_traffic.csv"
report_file = BASE_DIR / "network_report.txt"

# Settings
LARGE_PACKET_LIMIT = 1000

# Statistics
protocol_count = Counter()
source_count = Counter()
total_bytes = 0
large_records = []
all_records = []

# Check CSV file
if not csv_file.exists():
    print("ERROR: sample_traffic.csv not found!")
    raise SystemExit

try:
    # Read CSV file and ignore blank lines
    with open(csv_file, "r", encoding="utf-8-sig") as file:

        reader = csv.DictReader(
            (line for line in file if line.strip()),
            skipinitialspace=True
        )

        # Normalize column names
        if reader.fieldnames is None:
            raise ValueError("CSV file is empty!")

        reader.fieldnames = [
            name.strip().lower() for name in reader.fieldnames
        ]

        print("\nCSV Columns:", reader.fieldnames)

        required_columns = {
            "timestamp",
            "source_ip",
            "destination_ip",
            "protocol",
            "bytes"
        }

        if not required_columns.issubset(reader.fieldnames):
            raise ValueError(
                "CSV columns are missing or incorrect!"
            )

        # Process records
        for row in reader:

            timestamp = row["timestamp"].strip()
            source_ip = row["source_ip"].strip()
            destination_ip = row["destination_ip"].strip()
            protocol = row["protocol"].strip().upper()
            data_size = int(row["bytes"].strip())

            if not all([
                timestamp,
                source_ip,
                destination_ip,
                protocol
            ]):
                print("Skipping incomplete record")
                continue

            if data_size < 0:
                print("Skipping invalid packet size")
                continue

            record = {
                "timestamp": timestamp,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "protocol": protocol,
                "bytes": data_size
            }

            all_records.append(record)

            # Count protocols and source IPs
            protocol_count[protocol] += 1
            source_count[source_ip] += 1

            # Calculate total traffic
            total_bytes += data_size

            # Detect large records
            if data_size >= LARGE_PACKET_LIMIT:
                large_records.append(record)

    # Display analysis
    print("\n" + "=" * 50)
    print("             ANALYSIS RESULTS")
    print("=" * 50)

    print("\nTotal Records:", len(all_records))
    print("Total Traffic:", total_bytes, "bytes")

    print("\nProtocol Summary:")

    for protocol, count in protocol_count.items():
        print(f"{protocol}: {count} records")

    print("\nTop Source IP Addresses:")

    for ip, count in source_count.most_common(5):
        print(f"{ip}: {count} records")

    print("\nLarge Traffic Records:")

    if large_records:
        for record in large_records:
            print(
                record["source_ip"],
                "->",
                record["destination_ip"],
                "|",
                record["bytes"],
                "bytes"
            )
    else:
        print("No large records detected.")

    # Protocol filter
    print("\n" + "=" * 50)
    print("             PROTOCOL FILTER")
    print("=" * 50)

    selected_protocol = input(
        "\nEnter protocol to filter (TCP/UDP/ICMP or ALL): "
    ).strip().upper()

    if selected_protocol == "ALL":
        filtered_records = all_records
    else:
        filtered_records = [
            record for record in all_records
            if record["protocol"] == selected_protocol
        ]

    print("\nFiltered Records:")

    if filtered_records:
        for record in filtered_records:
            print(
                record["timestamp"],
                record["source_ip"],
                record["destination_ip"],
                record["protocol"],
                record["bytes"]
            )
    else:
        print("No matching records found.")

    # Generate report
    with open(report_file, "w", encoding="utf-8") as report:

        report.write("CyberShield Network Analysis Report\n")
        report.write("=" * 40 + "\n")

        report.write(
            f"\nTotal Records: {len(all_records)}\n"
        )

        report.write(
            f"Total Traffic: {total_bytes} bytes\n"
        )

        report.write("\nProtocol Summary:\n")

        for protocol, count in protocol_count.items():
            report.write(f"{protocol}: {count}\n")

        report.write("\nTop Source IPs:\n")

        for ip, count in source_count.most_common(5):
            report.write(f"{ip}: {count}\n")

        report.write("\nLarge Traffic Records:\n")

        for record in large_records:
            report.write(
                f"{record['source_ip']} -> "
                f"{record['destination_ip']} | "
                f"{record['bytes']} bytes\n"
            )

        report.write("\nFiltered Records:\n")

        for record in filtered_records:
            report.write(
                f"{record['timestamp']}, "
                f"{record['source_ip']}, "
                f"{record['destination_ip']}, "
                f"{record['protocol']}, "
                f"{record['bytes']}\n"
            )

    print("\nReport saved successfully!")
    print("File:", report_file.name)

    print("\nCyberShield Analysis Completed!")

except (ValueError, KeyError, csv.Error) as error:
    print("\nERROR:", error)

except OSError as error:
    print("\nFILE ERROR:", error)
