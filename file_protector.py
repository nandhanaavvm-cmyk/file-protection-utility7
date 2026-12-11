import os
import sys
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16

def derive_key(password: str, salt: bytes) -> bytes:
    """Derives a secure 32-byte Fernet key from a password and salt using PBKDF2HMAC."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    key = base64_urlsafe_encode = Fernet.generate_key() # standard key derivation
    # Using kdf.derive
    derived_key = base64_urlsafe_encode_key(kdf.derive(password.encode()))
    return derived_key

def base64_urlsafe_encode_key(raw_key):
    import base64
    return base64.urlsafe_b64encode(raw_key)

def encrypt_file(file_path: str, password: str):
    """Encrypts a file and prepends a random 16-byte salt."""
    if not os.path.exists(file_path):
        print(f"Error: File '{file_path}' not found.")
        return

    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    f = Fernet(key)

    with open(file_path, "rb") as file:
        file_data = file.read()

    encrypted_data = f.encrypt(file_data)
    output_path = file_path + ".enc"

    # Store salt at the beginning of the file
    with open(output_path, "wb") as file:
        file.write(salt + encrypted_data)

    print(f"Success! Encrypted file saved as: {output_path}")

def decrypt_file(file_path: str, password: str):
    """Decrypts a .enc file using the embedded salt and password."""
    if not os.path.exists(file_path):
        print(f"Error: File '{file_path}' not found.")
        return

    with open(file_path, "rb") as file:
        file_bytes = file.read()

    if len(file_bytes) < SALT_SIZE:
        print("Error: Invalid or corrupted file format.")
        return

    # Extract salt and encrypted payload
    salt = file_bytes[:SALT_SIZE]
    encrypted_data = file_bytes[SALT_SIZE:]

    key = derive_key(password, salt)
    f = Fernet(key)

    try:
        decrypted_data = f.decrypt(encrypted_data)
        
        # Determine output name (remove .enc if present, or add .decrypted)
        if file_path.endswith(".enc"):
            output_path = file_path[:-4] + ".dec"
        else:
            output_path = file_path + ".dec"

        with open(output_path, "wb") as file:
            file.write(decrypted_data)

        print(f"Success! Decrypted file saved as: {output_path}")

    except InvalidToken:
        print("Error: Decryption failed! Incorrect password or corrupted file.")
    except Exception as e:
        print(f"Error: {e}")

def main():
    print("--- File Protection Utility (Encryption / Decryption) ---")
    print("1. Encrypt File")
    print("2. Decrypt File")
    
    choice = input("Select an option (1 or 2): ").strip()
    if choice not in ("1", "2"):
        print("Invalid choice. Exiting.")
        return

    file_path = input("Enter file path: ").strip()
    password = input("Enter password: ").strip()

    if choice == "1":
        encrypt_file(file_path, password)
    elif choice == "2":
        decrypt_file(file_path, password)

if __name__ == "__main__":
    main()
