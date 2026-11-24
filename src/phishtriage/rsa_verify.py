"""P2: RSA PKCS#1 v1.5 signature verification written from scratch."""


def rsa_verify_pkcs1_v15(n: int, e: int, message: bytes, signature: bytes) -> bool:
    # TODO (M2-3): m = pow(int.from_bytes(signature, "big"), e, n); compare with the expected
    # padded encoding of SHA256(message).
    raise NotImplementedError
