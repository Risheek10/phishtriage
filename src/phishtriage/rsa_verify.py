"""P2: RSA PKCS#1 v1.5 signature verification written from scratch."""
import hashlib
import hmac

# DER prefix of DigestInfo for SHA-256 (RFC 8017, section 9.2, note 1)
SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")

def _expected_encoding(message: bytes, em_len: int) -> bytes:
    """EMSA-PKCS1-v1_5: 0x00 0x01 FF..FF 0x00 DigestInfo(SHA256(message))."""
    digest_info = SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(message).digest()
    pad_len = em_len - len(digest_info) - 3
    if pad_len < 8:
        raise ValueError("key too short for PKCS#1 v1.5 with SHA-256")
    return b"\x00\x01" + b"\xff" * pad_len + b"\x00" + digest_info

def rsa_verify_pkcs1_v15(n: int, e: int, message: bytes, signature: bytes) -> bool:
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False

    s = int.from_bytes(signature, "big")
    if s >= n:
        return False

    m = pow(s, e, n)
    em = m.to_bytes(k, "big")

    try:
        expected = _expected_encoding(message, k)
    except ValueError:
        return False

    # Compare the whole encoding instead of parsing the padding,
    # which avoids padding-parsing forgery bugs.
    return hmac.compare_digest(em, expected)
