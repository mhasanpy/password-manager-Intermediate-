# """
# Password Manager - A secure CLI password manager using AES encryption (Fernet).
# Requires: cryptography library  →  pip install cryptography
# """

import os
import json
import base64
import getpass
import hashlib
import secrets
import string
from pathlib import Path
#import cryptography.fernet # type: ignore
#from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
#from cryptography.hazmat.primitives import hashes


# ── Config ──────────────────────────────────────────────────────────────────

VAULT_FILE = Path.home() / ".password_vault.json"
ITERATIONS  = 480_000          # PBKDF2 rounds


# ── Crypto helpers ───────────────────────────────────────────────────────────

def _derive_key(master_password: str, salt: bytes) -> cryptography.fernet.Fernet:
    """Derive a Fernet key from the master password + salt via PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    key = base64.urlsafe_b64encode(kdf.derive(master_password.encode()))
    return cryptography.fernet.Fernet(key)


def generate_password(length: int = 16,
                       use_upper: bool = True,
                       use_digits: bool = True,
                       use_symbols: bool = True) -> str:
    """Generate a cryptographically secure random password."""
    chars = string.ascii_lowercase
    required = [secrets.choice(string.ascii_lowercase)]

    if use_upper:
        chars += string.ascii_uppercase
        required.append(secrets.choice(string.ascii_uppercase))
    if use_digits:
        chars += string.digits
        required.append(secrets.choice(string.digits))
    if use_symbols:
        chars += string.punctuation
        required.append(secrets.choice(string.punctuation))

    remaining = [secrets.choice(chars) for _ in range(length - len(required))]
    pool = required + remaining
    secrets.SystemRandom().shuffle(pool)
    return "".join(pool)


# ── Vault I/O ────────────────────────────────────────────────────────────────

class Vault:
    """Encrypted vault backed by a local JSON file."""

    def __init__(self, master_password: str):
        if VAULT_FILE.exists():
            raw = json.loads(VAULT_FILE.read_text())
            self._salt = base64.b64decode(raw["salt"])
            self._fernet = _derive_key(master_password, self._salt)
            try:
                decrypted = self._fernet.decrypt(raw["data"].encode())
                self._entries: dict = json.loads(decrypted)
            except cryptography.fernet.InvalidToken:
                raise ValueError("Wrong master password or corrupted vault.")
        else:
            # New vault
            self._salt = os.urandom(16)
            self._fernet = _derive_key(master_password, self._salt)
            self._entries = {}
            self._save()
            print("✓ New vault created.")

    # ── Persistence ──────────────────────────────────────────────────────────

    def _save(self):
        encrypted = self._fernet.encrypt(json.dumps(self._entries).encode()).decode()
        payload = {
            "salt": base64.b64encode(self._salt).decode(),
            "data": encrypted,
        }
        VAULT_FILE.write_text(json.dumps(payload, indent=2))

    # ── CRUD ─────────────────────────────────────────────────────────────────

    def add(self, service: str, username: str, password: str, notes: str = ""):
        key = service.lower()
        self._entries[key] = {
            "service":  service,
            "username": username,
            "password": password,
            "notes":    notes,
        }
        self._save()
        print(f"✓ Entry saved for '{service}'.")

    def get(self, service: str) -> dict | None:
        return self._entries.get(service.lower())

    def delete(self, service: str) -> bool:
        key = service.lower()
        if key in self._entries:
            del self._entries[key]
            self._save()
            return True
        return False

    def list_services(self) -> list[str]:
        return sorted(e["service"] for e in self._entries.values())

    def search(self, query: str) -> list[dict]:
        q = query.lower()
        return [e for k, e in self._entries.items() if q in k or q in e["username"].lower()]

    def update_master_password(self, new_password: str):
        self._salt = os.urandom(16)
        self._fernet = _derive_key(new_password, self._salt)
        self._save()
        print("✓ Master password updated.")


# ── CLI ──────────────────────────────────────────────────────────────────────

def _prompt_master(prompt: str = "Master password") -> str:
    return getpass.getpass(f"{prompt}: ")


def cmd_add(vault: Vault):
    service  = input("Service / website: ").strip()
    username = input("Username / email : ").strip()

    choice = input("Generate a password? [Y/n]: ").strip().lower()
    if choice != "n":
        try:
            length = int(input("Length [16]: ").strip() or "16")
        except ValueError:
            length = 16
        password = generate_password(length)
        print(f"Generated: {password}")
    else:
        password = getpass.getpass("Password: ")

    notes = input("Notes (optional): ").strip()
    vault.add(service, username, password, notes)


def cmd_get(vault: Vault):
    service = input("Service name: ").strip()
    entry = vault.get(service)
    if entry:
        print(f"\n  Service : {entry['service']}")
        print(f"  Username: {entry['username']}")
        print(f"  Password: {entry['password']}")
        if entry["notes"]:
            print(f"  Notes   : {entry['notes']}")
        print()
    else:
        print(f"No entry found for '{service}'.")


def cmd_delete(vault: Vault):
    service = input("Service to delete: ").strip()
    confirm = input(f"Delete '{service}'? [y/N]: ").strip().lower()
    if confirm == "y":
        if vault.delete(service):
            print(f"✓ '{service}' deleted.")
        else:
            print("Entry not found.")


def cmd_list(vault: Vault):
    services = vault.list_services()
    if services:
        print("\nStored services:")
        for s in services:
            print(f"  • {s}")
        print()
    else:
        print("Vault is empty.")


def cmd_search(vault: Vault):
    query = input("Search query: ").strip()
    results = vault.search(query)
    if results:
        for e in results:
            print(f"  {e['service']} — {e['username']}")
    else:
        print("No matches.")


def cmd_generate():
    try:
        length = int(input("Length [20]: ").strip() or "20")
    except ValueError:
        length = 20
    pw = generate_password(length)
    print(f"Password: {pw}")


def cmd_change_master(vault: Vault):
    new_pw  = getpass.getpass("New master password: ")
    confirm = getpass.getpass("Confirm           : ")
    if new_pw != confirm:
        print("Passwords don't match.")
        return
    vault.update_master_password(new_pw)


MENU = """
╔══════════════════════════════╗
║     🔐  Password Manager     ║
╠══════════════════════════════╣
║  1  Add / update entry       ║
║  2  Get entry                ║
║  3  List all services        ║
║  4  Search entries           ║
║  5  Delete entry             ║
║  6  Generate password        ║
║  7  Change master password   ║
║  q  Quit                     ║
╚══════════════════════════════╝"""


def main():
    print("\n🔐 Password Manager")
    print("─" * 30)

    master = _prompt_master()
    try:
        vault = Vault(master)
    except ValueError as e:
        print(f"Error: {e}")
        return

    print("✓ Vault unlocked.\n")

    actions = {
        "1": cmd_add,
        "2": cmd_get,
        "3": cmd_list,
        "4": cmd_search,
        "5": cmd_delete,
        "6": lambda _: cmd_generate(),
        "7": cmd_change_master,
    }

    while True:
        print(MENU)
        choice = input("Choice: ").strip().lower()
        if choice == "q":
            print("Goodbye.")
            break
        action = actions.get(choice)
        if action:
            try:
                action(vault)
            except KeyboardInterrupt:
                print()
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()