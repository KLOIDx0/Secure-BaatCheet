# Secure Chat

A client-server chat with registration, login, encrypted messages, and routing between users.
Two builds are included:

- **v1-baseline** (tag): the original build. Intentionally weak; used for the attack tests.
- **v2-hardened** (branch): the hardened build, with signed key exchange, HKDF key derivation, and PBKDF2 password hashing.

## Requirements

- Python 3.8 or newer
- pycryptodome

Install:

```
pip install pycryptodome
```

On Debian or Kali, if pip refuses:

```
pip3 install pycryptodome --break-system-packages
```

## Files

| File | Purpose |
|---|---|
| server.py | Chat server, listens on port 8080 |
| client.py | Chat client, connects to localhost:8080 by default |
| dh.py | Diffie-Hellman key pair and shared secret |
| dh_params.py | Diffie-Hellman group (RFC 3526, group 14) |
| keys.py | Derives the 32-byte session key |
| crypto_util.py | AES-256-GCM encrypt and decrypt |
| auth.py | User registration and login (credentials in users.txt) |
| PROTOCOL.md | Message formats |

v2 also uses:

| File | Purpose |
|---|---|
| server_pub.pem | Server public key (committed; the client trusts this) |
| server_key.pem | Server private key (not committed; keep it on the server only) |

## Run v1-baseline

```
git checkout v1-baseline
python3 server.py
```

In another terminal:

```
python3 client.py
```

Choose `2` to register, enter a username and password, then chat.

To send a message: `to:<username>|<text>`
To leave: `bye`

## Run v2-hardened

```
git checkout v2-hardened
```

Generate the server key pair (first time only):

```
openssl genrsa -out server_key.pem 2048
openssl rsa -in server_key.pem -pubout -out server_pub.pem
```

Delete any old `users.txt`. The v2 password format is different, so old accounts will not log in.

Start the server:

```
python3 server.py
```

Start the client in another terminal:

```
python3 client.py
```

The client checks the server's signature before it sends any login. If the signature is wrong, it prints a warning and closes.

## Tests

- Tamper test (message): change one byte of an encrypted message, and decryption fails with `MAC check failed`.
- Tamper test (key exchange): a signature on one value must not verify against another.

## Security notes

- Do not run the attack scripts (`mitm.py`, cracking scripts) against any system you do not own.
- The v1 build is for demonstration only. Do not use it for real communication.
- `users.txt`, `server_key.pem`, and `secBat.token.txt` are git-ignored and must not be shared.

## Project

CY2004 Cyber Security semester project, FAST School of Computing, NUCES.
