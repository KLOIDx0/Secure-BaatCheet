import hmac
import hashlib
import secrets
from pathlib import Path

PBKDF2_ITERATIONS = 600_000

CRED_FILE = Path("users.txt")


def make_salt():
       # 16 random bytes, unique per user
       return secrets.token_bytes(16)


def hash_password(password, salt):
    # Slow on purpose: 600,000 rounds of HMAC-SHA256 per guess
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)


def find_user(username):
       # Returns (salt, hash) as bytes, or None if the user does not exist
       if not CRED_FILE.exists():
           return None
       for line in CRED_FILE.read_text().splitlines():
           name, salt_hex, hash_hex = line.split(":")
           if name == username:
               return bytes.fromhex(salt_hex), bytes.fromhex(hash_hex)
       return None

def valid_credentials(username, password):
       # Reject empty values, and characters that break the file format
       if not username or not password:
           return False
       if ":" in username or "|" in username or len(username) > 32:
           return False
       return True


def register(username, password):
       if not valid_credentials(username, password):
       	  return False
       if find_user(username) is not None:
           return False
       salt = make_salt()
       digest = hash_password(password, salt)
       with CRED_FILE.open("a") as f:
           f.write(f"{username}:{salt.hex()}:{digest.hex()}\n")
       return True

def verify_login(username, password):
       if not valid_credentials(username, password):
       	  return False
       record = find_user(username)
       if record is None:
           return False
       salt, stored = record
       return hmac.compare_digest(hash_password(password, salt), stored)
