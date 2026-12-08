import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from phishtriage.rsa_verify import rsa_verify_pkcs1_v15

MESSAGE = b"from:alice@example.com\r\nsubject:hello\r\n"


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _sign(key, message):
    return key.sign(message, padding.PKCS1v15(), hashes.SHA256())


def _numbers(key):
    nums = key.public_key().public_numbers()
    return nums.n, nums.e


def test_valid_signature(key):
    n, e = _numbers(key)
    assert rsa_verify_pkcs1_v15(n, e, MESSAGE, _sign(key, MESSAGE)) is True


def test_tampered_message(key):
    n, e = _numbers(key)
    sig = _sign(key, MESSAGE)
    assert rsa_verify_pkcs1_v15(n, e, MESSAGE + b"x", sig) is False


def test_tampered_signature(key):
    n, e = _numbers(key)
    sig = bytearray(_sign(key, MESSAGE))
    sig[10] ^= 0x01
    assert rsa_verify_pkcs1_v15(n, e, MESSAGE, bytes(sig)) is False


def test_wrong_key(key):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n, e = _numbers(other)
    assert rsa_verify_pkcs1_v15(n, e, MESSAGE, _sign(key, MESSAGE)) is False


def test_wrong_length_signature(key):
    n, e = _numbers(key)
    sig = _sign(key, MESSAGE)
    assert rsa_verify_pkcs1_v15(n, e, MESSAGE, sig[1:]) is False
    assert rsa_verify_pkcs1_v15(n, e, MESSAGE, b"\x00" + sig) is False


def test_signature_not_below_modulus(key):
    n, e = _numbers(key)
    assert rsa_verify_pkcs1_v15(n, e, MESSAGE, n.to_bytes(256, "big")) is False


def test_key_too_short_returns_false():
    assert rsa_verify_pkcs1_v15(3233, 17, MESSAGE, b"\x00\x01") is False


def test_agrees_with_library_on_many_messages(key):
    n, e = _numbers(key)
    for i in range(20):
        msg = f"message {i}".encode()
        sig = _sign(key, msg)
        assert rsa_verify_pkcs1_v15(n, e, msg, sig) is True
        assert rsa_verify_pkcs1_v15(n, e, msg + b"!", sig) is False
