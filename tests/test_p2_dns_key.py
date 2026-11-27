import base64
import pytest
import dns.resolver
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from phishtriage import dns_key
from phishtriage.dns_key import (
    DnsKeyError, fetch_public_key, register_mock_key, clear_mock_keys, _parse_key_record,
)

@pytest.fixture(autouse=True)
def _reset_mocks():
    clear_mock_keys()
    yield
    clear_mock_keys()

@pytest.fixture(scope="module")
def real_key():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der = priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return priv.public_key().public_numbers(), base64.b64encode(der).decode()

def test_mock_key_is_returned():
    register_mock_key("s1", "Example.com", 3233, 17)
    assert fetch_public_key("s1", "example.com") == {"n": 3233, "e": 17, "key_bits": 12}

def test_parse_valid_record(real_key):
    numbers, b64 = real_key
    result = _parse_key_record(f"v=DKIM1; k=rsa; p={b64}")
    assert result == {"n": numbers.n, "e": numbers.e, "key_bits": 2048}

def test_parse_record_with_spaces_in_p(real_key):
    _, b64 = real_key
    spaced = " ".join(b64[i:i + 50] for i in range(0, len(b64), 50))
    assert _parse_key_record(f"v=DKIM1; p={spaced}")["key_bits"] == 2048

@pytest.mark.parametrize("record", [
    "v=DKIM1; k=rsa; p=",              # revoked
    "v=DKIM1; k=ed25519; p=abcd",      # unsupported type
    "v=DKIM2; p=abcd",                 # wrong version
    "v=DKIM1; p=!!!notbase64!!!",      # bad base64
    "v=DKIM1; p=AAAA",                 # valid base64, not a key
])
def test_parse_bad_records(record):
    with pytest.raises(DnsKeyError):
        _parse_key_record(record)

class _FakeRdata:
    def __init__(self, *strings):
        self.strings = [s.encode() for s in strings]

def test_dns_path_joins_split_txt_strings(monkeypatch, real_key):
    numbers, b64 = real_key
    half = len(b64) // 2
    rdata = _FakeRdata(f"v=DKIM1; k=rsa; p={b64[:half]}", b64[half:])
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", lambda self, name, rtype: [rdata])
    assert fetch_public_key("sel", "example.com")["n"] == numbers.n

def test_dns_failure_becomes_dnskeyerror(monkeypatch):
    def boom(self, name, rtype):
        raise dns.resolver.NXDOMAIN()
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", boom)
    with pytest.raises(DnsKeyError):
        fetch_public_key("nope", "example.com")