
import hashlib
from pathlib import Path

print("=" * 45)
print("       CYBERSHIELD")
print("    FILE INTEGRITY MONITOR")
print("=" * 45)

# Create a sample file for testing
file_path = Path("sample.txt")
baseline_path = Path("sample.sha256")

if not file_path.exists():
    file_path.write_text(
        "This is my original CyberShield test file."
    )

# Calculate SHA-256 hash
file_data = file_path.read_bytes()
current_hash = hashlib.sha256(file_data).hexdigest()

print("\nFile:", file_path.name)
print("SHA-256:", current_hash)

# Check file integrity
if not baseline_path.exists():

    baseline_path.write_text(current_hash)

    print("\nBaseline created!")
    print("Run the program again to verify the file.")

else:

    saved_hash = baseline_path.read_text().strip()

    print("\nIntegrity Check:")

    if current_hash == saved_hash:
        print("STATUS: No changes detected.")
        print("File integrity verified.")

    else:
        print("WARNING: File has been modified!")
        print("STATUS: Integrity check failed.")

print("\nCyberShield Scan Completed!")
