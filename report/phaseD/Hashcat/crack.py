import hashlib
import sys

users = [line.strip().split(":") for line in open("users.txt") if line.strip()]
words = [w.rstrip("\n") for w in open(sys.argv[1], errors="ignore")]

for name, salt_hex, hash_hex in users:
    salt = bytes.fromhex(salt_hex)
    found = "NOT FOUND"
    for w in words:
        if hashlib.sha256(salt + w.encode()).hexdigest() == hash_hex:
            found = w
            break
    print(name, "->", found)
