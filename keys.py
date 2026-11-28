from Crypto.Protocol.KDF import HKDF
from Crypto.Hash import SHA256


def derive_key(shared):
    # Turn the DH integer into bytes, then expand it into a 32-byte AES-256 key
    length = (shared.bit_length() + 7) // 8
    secret = shared.to_bytes(length, "big")
    return HKDF(master=secret, key_len=32, salt=None,
                hashmod=SHA256, context=b"secure-chat v2 session key")
