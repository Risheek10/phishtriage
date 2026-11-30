"""P1: DKIM parsing, canonicalization and body hash."""
from .models import ParsedEmail

########################################################################################################
REQUIRED_TAGS = ("v", "a", "b", "bh", "d", "h", "s")


# M1-2: split DKIM-Signature header -> {tag: value} dict (folding whitespace removed)...
def parse_dkim_signature(value: str) -> dict:
    """Split the DKIM Signature header into its tags (d, s, a, c, h, bh, b, l, x ...)."""
    
    tags = {}
    for piece in value.split(";"):
        piece = piece.strip()
        
        if not piece:
            continue

        if "=" not in piece:
            raise ValueError(f"Malformed DKIM tag: {piece!r}")

        name, val = piece.split("=", 1)
        name = name.strip()
        val = "".join(val.split())

        if name in tags:
            raise ValueError(f"Duplicate DKIM tag: {name}")
        tags[name] = val

    missing = [t for t in REQUIRED_TAGS if t not in tags]
    if missing:
        raise ValueError(f"Missing required DKIM tags: {missing}")

    return tags
########################################################################################################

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
