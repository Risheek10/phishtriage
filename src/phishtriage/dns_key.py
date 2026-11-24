"""P2: look up the sender's public key in DNS."""


def fetch_public_key(selector: str, domain: str) -> dict:
    """Return {"n": int, "e": int, "key_bits": int}. Query TXT at selector._domainkey.domain.
    Keep a mock fallback so tests do not need the network."""
    raise NotImplementedError
