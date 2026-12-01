
from cryptography.fernet import Fernet
import os

print("=" * 50)
print("       CyberShield File Encryption Tool")
print("=" * 50)

# Generate or load encryption key
key_file = "key.key"

if os.path.exists(key_file):
    with open(key_file, "rb") as file:
        key = file.read()
else:
    key = Fernet.generate_key()

    with open(key_file, "wb") as file:
        file.write(key)

cipher = Fernet(key)

# Menu
print("\n1. Encrypt File")
print("2. Decrypt File")

choice = input("\nEnter your choice: ")

if choice == "1":

    input_file = "sample.txt"
    output_file = "sample.txt.encrypted"

    if not os.path.exists(input_file):
        print("ERROR: Sample file not found!")

    else:
        with open(input_file, "rb") as file:
            data = file.read()

        encrypted_data = cipher.encrypt(data)

        with open(output_file, "wb") as file:
            file.write(encrypted_data)

        print("\nFile encrypted successfully!")
        print("Encrypted file:", output_file)

elif choice == "2":

    input_file = "sample.txt.encrypted"
    output_file = "decrypted_sample.txt"

    if not os.path.exists(input_file):
        print("ERROR: Encrypted file not found!")

    else:
        with open(input_file, "rb") as file:
            encrypted_data = file.read()

        try:
            decrypted_data = cipher.decrypt(encrypted_data)

            with open(output_file, "wb") as file:
                file.write(decrypted_data)

            print("\nFile decrypted successfully!")
            print("Decrypted file:", output_file)

        except Exception:
            print("ERROR: Decryption failed!")

else:
    print("Invalid choice!")

print("\nCyberShield Module 07 Completed!")
