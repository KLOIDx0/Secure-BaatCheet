import hashlib
users = [l.strip().split(":") for l in open("users.txt") if l.strip()]
words = [w.strip() for w in open("known.txt") if w.strip()]
for name, salt_hex, h in users:
    salt = bytes.fromhex(salt_hex)
    hits = [w for w in words if hashlib.sha256(salt + w.encode()).hexdigest() == h]
    print(name, "->", hits or "NO MATCH")
