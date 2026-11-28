import socket
import base64
import threading

from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256

from dh import make_keypair, shared_secret
from keys import derive_key
from crypto_util import encrypt, decrypt


def send_msg(sock, data):
    """Send one framed, base64-encoded message.
    Base64 output is ASCII and never contains a newline, so one line == one message."""
    sock.sendall(base64.b64encode(data) + b"\n")


def recv_msg(reader):
    """Read one framed message. Returns raw bytes, or None if the peer closed."""
    line = reader.readline()
    if not line:
        return None
    return base64.b64decode(line.strip())


def create_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect(('localhost', 8080))
    return sock


def receiver(reader, K):
    # Runs in the background and prints anything the server sends
    while True:
        line = recv_msg(reader)
        if line is None:
            print("\nServer closed the connection.")
            break
        print("\n" + decrypt(K, line).decode('utf-8'))
        print("You (Client): ", end="", flush=True)


def main():
    print("\n\t>>>>>>>>>> XYZ University Chat Client <<<<<<<<<<\n\n")
    sock = create_socket()
    reader = sock.makefile('rb')

    # DH handshake: send our public value A, receive the server's signed B
    a, A = make_keypair()
    send_msg(sock, A.to_bytes(256, "big"))

    reply = recv_msg(reader)
    B_bytes, signature = reply[:256], reply[256:]
    server_pub = RSA.import_key(open("server_pub.pem").read())
    try:
        pkcs1_15.new(server_pub).verify(SHA256.new(B_bytes), signature)
    except (ValueError, TypeError):
        print("Server signature invalid. Possible man-in-the-middle. Closing.")
        reader.close()
        sock.close()
        raise SystemExit

    B = int.from_bytes(B_bytes, "big")
    K = derive_key(shared_secret(a, B))

    # Login or register
    while True:
        choice = input("(1) login  (2) register: ").strip()
        cmd = "login" if choice == "1" else "register"
        user = input("Username: ").strip()
        pw = input("Password: ")
        send_msg(sock, encrypt(K, f"{cmd}|{user}|{pw}".encode('utf-8')))
        reply = recv_msg(reader)
        if reply is None:
            print("Server closed the connection.")
            reader.close()
            sock.close()
            raise SystemExit
        if decrypt(K, reply) == b"ok":
            print("Logged in as", user)
            break
        print("Login failed. Try again.")

    # Chat: receiver runs in the background, sender in the foreground
    try:
        threading.Thread(target=receiver, args=(reader, K), daemon=True).start()
        while True:
            message = input("You (Client): ")
            send_msg(sock, encrypt(K, message.encode('utf-8')))
            if message == "bye":
                print("You disconnected from the chat.")
                break
    finally:
        reader.close()
        sock.close()


if __name__ == "__main__":
    main()
