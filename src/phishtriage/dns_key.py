"""P2: look up the sender's public key in DNS."""
import base64

import dns.exception
import dns.resolver
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

DNS_TIMEOUT_SECONDS = 5.0

class DnsKeyError(Exception):
    "The key could not be fetched or parsed. verify_email set to failed_step = 'dns'"

# Mock fallback so tests do not need the network. Checked before real DNS.
_MOCK_KEYS: dict = {}

def register_mock_key(selector: str, domain: str, n:int, e: int) -> None:
    _MOCK_KEYS[(selector.lower(), domain.lower())] = {"n": n, "e": e, "key_bits": n.bit_length()}

def clear_mock_keys() -> None:
    _MOCK_KEYS.clear()

def _parse_key_record(record: str) -> dict:
    tags = {}
    for part in record.split(";"):
        name, sep, value = part.partition("=")
        if sep:
            tags[name.strip().lower()] = value.strip()

    if tags.get("v", "DKIM1") != "DKIM1":
        raise DnsKeyError("unsupported key record version")
    if tags.get("k", "rsa").lower() != "rsa":
        raise DnsKeyError(f"unsupported key types: {tags['k']}")
    
    p = "".join(tags.get("p", "").split())
    if not p:
        raise DnsKeyError("key has been revoked (empty p = tag)")

    try:
        key = load_der_public_key(base64.b64decode(p, validate = True))
    except ValueError as exc:
        raise DnsKeyError(f"could not parse public key: {exc}") from exc

    if not isinstance(key, rsa.RSAPublicKey):
        raise DnsKeyError("public key is not an RSA key")

    numbers = key.public_numbers()
    return {"n": numbers.n, "e": numbers.e, "key_bits": numbers.n.bit_length()}

def fetch_public_key(selector: str, domain: str) -> dict:
    selector, domain = selector.strip(), domain.strip().strip(".")
    mock = _MOCK_KEYS.get((selector.lower(), domain.lower()))
    if mock is not None:
        return dict(mock)

    name = f"{selector}._domainkey.{domain}"

    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT_SECONDS
    try:
        answers = resolver.resolve(name, "TXT")
    except dns.exception.DNSException as exc:
        raise DnsKeyError(f"DNS lookup for {name} failed: {exc}") from exc

    error = DnsKeyError(f"no DKIM key record found at {name}")
    for rdata in answers:
        record = b"".join(rdata.strings).decode("ascii", errors = "replace")
        try:
            return _parse_key_record(record)
        except DnsKeyError as exc:
            error = exc
    raise error
