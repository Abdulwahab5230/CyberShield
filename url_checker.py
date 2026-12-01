
from urllib.parse import urlparse
import re

print("=" * 45)
print("       CYBERSHIELD")
print("      URL SAFETY CHECKER")
print("=" * 45)

url = input("\nEnter a URL to check: ").strip()

# Basic URL checks
risk_points = 0
warnings = []

parsed = urlparse(url)
hostname = parsed.hostname or ""

if parsed.scheme != "https":
    risk_points += 1
    warnings.append("URL does not use HTTPS.")

if "@" in parsed.netloc:
    risk_points += 2
    warnings.append("URL contains an @ symbol.")

if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
    risk_points += 2
    warnings.append("URL uses an IP address as its host.")

if len(url) > 100:
    risk_points += 1
    warnings.append("URL is unusually long.")

if hostname.startswith("xn--"):
    risk_points += 2
    warnings.append("Hostname uses punycode.")

print("\n========== RESULTS ==========")

if not parsed.scheme or not hostname:
    print("Invalid URL format.")

else:
    print("Website:", hostname)

    if risk_points == 0:
        print("Result: No basic warning detected.")
    elif risk_points <= 2:
        print("Result: Use caution.")
    else:
        print("Result: Suspicious indicators detected!")

    if warnings:
        print("\nWarnings:")
        for warning in warnings:
            print("-", warning)

print("\nCyberShield Scan Completed!")
