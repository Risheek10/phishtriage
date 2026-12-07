"""P2: RSA PKCS#1 v1.5 signature verification written from scratch."""
import hashlib
import hmac

# DigestInfo prefix -> "the next 32 bytes are a SHA-256 hash" (RFC 8017, section 9.2)
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def rsa_verify_pkcs1_v15(n: int, e: int, message: bytes, signature: bytes) -> bool:
    """True if signature is a valid RSA PKCS#1 v1.5 SHA-256 signature of message under (n, e)."""
    k = (n.bit_length() + 7) // 8       # key len in bytes (256 for 2048-bit)
    if len(signature) != k:
        return False

    s = int.from_bytes(signature, "big")        # signature bytes -> num
    if s >= n:
        return False

    m = pow(s, e, n)        # s^e mod n (lecture 7)
    em = m.to_bytes(k, "big")       # number -> k bytes (the "encoded message")

    t = SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
    if k < len(t) + 11:     # key too small to hold the padding
        return False

    # 00 01 FF..FF 00 DigestInfo Hash -> must match EXACTLY...
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected)