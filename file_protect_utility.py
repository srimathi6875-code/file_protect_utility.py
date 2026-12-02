import base64
import getpass
import hashlib
import os
import sys
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class FileProtector:

    def __init__(self, iterations=480_000):
        self.iterations = iterations
        self.salt_size = 16

    def _derive_key(self, password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=self.iterations,
        )
        return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))

    def encrypt_file(
        self, filepath: str, password: str, remove_original: bool = False
    ) -> str:
        if not os.path.isfile(filepath):
            raise FileNotFoundError(f"File not found: {filepath}")

        salt = os.urandom(self.salt_size)
        key = self._derive_key(password, salt)
        fernet = Fernet(key)

        with open(filepath, "rb") as f:
            original_data = f.read()

        encrypted_data = fernet.encrypt(original_data)
        output_path = f"{filepath}.enc"

        # Store the 16-byte random salt at the start of the encrypted file
        with open(output_path, "wb") as f:
            f.write(salt + encrypted_data)

        if remove_original:
            os.remove(filepath)

        return output_path

    def decrypt_file(
        self, enc_filepath: str, password: str, remove_encrypted: bool = False
    ) -> str:
        if not os.path.isfile(enc_filepath):
            raise FileNotFoundError(f"File not found: {enc_filepath}")

        with open(enc_filepath, "rb") as f:
            raw_data = f.read()

        if len(raw_data) <= self.salt_size:
            raise ValueError("Corrupted or invalid encrypted file.")

        salt = raw_data[: self.salt_size]
        encrypted_data = raw_data[self.salt_size :]
        key = self._derive_key(password, salt)
        fernet = Fernet(key)

        try:
            decrypted_data = fernet.decrypt(encrypted_data)
        except InvalidToken:
            raise ValueError(
                "Decryption failed: Wrong password or file has been tampered with."
            )

        output_path = (
            enc_filepath[:-4]
            if enc_filepath.endswith(".enc")
            else f"{enc_filepath}.dec"
        )
        with open(output_path, "wb") as f:
            f.write(decrypted_data)

        if remove_encrypted:
            os.remove(enc_filepath)

        return output_path

    @staticmethod
    def calculate_sha256(filepath: str) -> str:
        if not os.path.isfile(filepath):
            raise FileNotFoundError(f"File not found: {filepath}")

        sha256 = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        return sha256.hexdigest()


def main():
    protector = FileProtector()
    print("=== File Protection Utility ===")
    print("1. Encrypt a file")
    print("2. Decrypt a file")
    print("3. Generate SHA-256 integrity hash")

    choice = input("\nSelect an option (1/2/3): ").strip()
    filepath = input("Enter file path: ").strip().strip('"')

    try:
        if choice == "1":
            password = getpass.getpass("Set encryption password: ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm or not password:
                print("Error: Passwords do not match or are empty.")
                return
            delete_orig = (
                input("Delete original unencrypted file? (y/n): ").lower()
                == "y"
            )
            out = protector.encrypt_file(
                filepath, password, remove_original=delete_orig
            )
            print(f"Success! Encrypted file saved as: {out}")

        elif choice == "2":
            password = getpass.getpass("Enter decryption password: ")
            delete_enc = (
                input("Delete .enc file after decryption? (y/n): ").lower()
                == "y"
            )
            out = protector.decrypt_file(
                filepath, password, remove_encrypted=delete_enc
            )
            print(f"Success! Decrypted file restored to: {out}")

        elif choice == "3":
            file_hash = protector.calculate_sha256(filepath)
            print(f"SHA-256 Checksum: {file_hash}")

        else:
            print("Invalid option selected.")

    except Exception as e:
        print(f"Error: {e}")


if __name__ == "__main__":
    main()
