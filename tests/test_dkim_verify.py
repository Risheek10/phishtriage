"""Tests for rsa_verify (from scratch) and verify_email (the full 5-step DKIM check).
A fresh RSA key is generated and registered as a mock DNS key, so no network or real emails are needed."""
import base64
import hashlib
import pytest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from phishtriage.dkim_canon import build_signed_data, canonicalize_body, parse_dkim_signature
from phishtriage.dkim_verify import verify_email
from phishtriage.dns_key import clear_mock_keys, register_mock_key
from phishtriage.parser import parse_eml
from phishtriage.rsa_verify import rsa_verify_pkcs1_v15


BODY = b"Hello there,\r\nThis is a test.\r\n"
BH = base64.b64encode(hashlib.sha256(canonicalize_body(BODY, "relaxed")).digest()).decode()


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(autouse=True)
def _mock_dns(key):
    nums = key.public_key().public_numbers()
    register_mock_key("s1", "example.com", nums.n, nums.e)
    yield
    clear_mock_keys()


def _raw(b_value: str, subject: str = "Hi", body: bytes = BODY, selector: str = "s1") -> bytes:
    return (b"From: Alice <alice@example.com>\r\n"
            b"To: bob@x.org\r\n"
            b"Subject: " + subject.encode() + b"\r\n"
            b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=" + selector.encode() + b";\r\n"
            b"\th=from:to:subject; bh=" + BH.encode() + b";\r\n\tb=" + b_value.encode() + b"\r\n"
            b"\r\n" + body)


def _write(tmp_path, raw: bytes, name: str = "mail.eml") -> str:
    p = tmp_path / name
    p.write_bytes(raw)
    return str(p)


@pytest.fixture
def signature(tmp_path, key):
    """Sign the test email for real: build the signed data with b= empty, then sign it."""
    e = parse_eml(_write(tmp_path, _raw(""), "unsigned.eml"))
    data = build_signed_data(e, parse_dkim_signature(e.dkim_headers[0]))
    b = base64.b64encode(key.sign(data, padding.PKCS1v15(), hashes.SHA256())).decode()
    return b[:60] + "\r\n\t" + b[60:]


################ rsa_verify ################

def test_rsa_verify_matches_library(key):
    nums = key.public_key().public_numbers()
    sig = key.sign(b"hello", padding.PKCS1v15(), hashes.SHA256())
    assert rsa_verify_pkcs1_v15(nums.n, nums.e, b"hello", sig) is True
    assert rsa_verify_pkcs1_v15(nums.n, nums.e, b"hellp", sig) is False


def test_rsa_verify_rejects_wrong_length_and_garbage(key):
    nums = key.public_key().public_numbers()
    assert rsa_verify_pkcs1_v15(nums.n, nums.e, b"hello", b"\x01\x02") is False
    assert rsa_verify_pkcs1_v15(nums.n, nums.e, b"hello", b"\x00" * 256) is False


################ verify_email (5 steps) ################

def test_valid_email_passes(tmp_path, signature):
    r = verify_email(parse_eml(_write(tmp_path, _raw(signature))))
    assert (r.status, r.failed_step, r.domain, r.selector) == ("pass", None, "example.com", "s1")
    assert r.details["key_bits"] == 2048


def test_body_tamper_fails_at_body_hash(tmp_path, signature):
    raw = _raw(signature, body=BODY.replace(b"test", b"tEst"))
    r = verify_email(parse_eml(_write(tmp_path, raw)))
    assert (r.status, r.failed_step) == ("fail", "body_hash")


def test_subject_tamper_fails_at_signature(tmp_path, signature):
    r = verify_email(parse_eml(_write(tmp_path, _raw(signature, subject="URGENT"))))
    assert (r.status, r.failed_step) == ("fail", "signature")


def test_unknown_key_fails_at_dns(tmp_path, signature):
    r = verify_email(parse_eml(_write(tmp_path, _raw(signature, selector="zz"))))
    assert (r.status, r.failed_step) == ("fail", "dns")


def test_no_signature_is_none(tmp_path):
    r = verify_email(parse_eml(_write(tmp_path, b"From: a@b.com\r\nSubject: x\r\n\r\nhi\r\n")))
    assert r.status == "none"


def test_two_signatures_pass_if_one_passes(tmp_path, signature):
    raw = _raw(signature).replace(
        b"DKIM-Signature:",
        b"DKIM-Signature: v=1; a=rsa-sha256; d=esp.net; s=x; h=from; bh=AAAA; b=BBBB\r\nDKIM-Signature:", 1)
    
    r = verify_email(parse_eml(_write(tmp_path, raw)))
    assert r.status == "pass" and r.domain == "example.com"
    assert r.details["signatures_checked"] == 2