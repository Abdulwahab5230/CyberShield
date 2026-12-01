
import re

print("=" * 45)
print("       CyberShield Password Analyzer")
print("=" * 45)

password = input("Enter a sample password to test: ")

score = 0
suggestions = []

# Check password length
if len(password) >= 8:
    score += 1
else:
    suggestions.append("Use at least 8 characters.")

# Check uppercase letters
if re.search(r"[A-Z]", password):
    score += 1
else:
    suggestions.append("Add an uppercase letter.")

# Check lowercase letters
if re.search(r"[a-z]", password):
    score += 1
else:
    suggestions.append("Add a lowercase letter.")

# Check numbers
if re.search(r"[0-9]", password):
    score += 1
else:
    suggestions.append("Add a number.")

# Check special characters
if re.search(r"[^A-Za-z0-9]", password):
    score += 1
else:
    suggestions.append("Add a special character.")

# Display result
print("\n========== RESULTS ==========")

if score <= 2:
    print("Strength: WEAK")
elif score <= 4:
    print("Strength: MODERATE")
else:
    print("Strength: STRONG")

print("Security Score:", score, "/ 5")

if suggestions:
    print("\nSuggestions:")
    for suggestion in suggestions:
        print("-", suggestion)
else:
    print("Good! All basic checks passed.")

print("\nCyberShield Module 06 Completed!")
