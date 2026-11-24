"""P1: DKIM parsing, canonicalization and body hash."""
from .models import ParsedEmail


def parse_dkim_signature(value: str) -> dict:
    """Split the DKIM Signature header into its tags (d, s, a, c, h, bh, b, l, x ...)."""
    raise NotImplementedError


def canonicalize_body(body: bytes, method: str) -> bytes:
    """method is "simple" or "relaxed"."""
    raise NotImplementedError


def canonicalize_header(name: str, value: str, method: str) -> bytes:
    raise NotImplementedError


def body_hash_ok(parsed: ParsedEmail, sig_tags: dict) -> bool:
    raise NotImplementedError


def build_signed_data(parsed: ParsedEmail, sig_tags: dict) -> bytes:
    """Canonical signed headers (chosen by the h tag) plus the DKIM Signature header with an empty b value."""
    raise NotImplementedError
