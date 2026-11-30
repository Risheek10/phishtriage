"""P1: DKIM parsing, canonicalization and body hash."""
import re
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


# M1-3/M1-4: canonicalize the body (relaxed: squash spaces, strip line ends + trailing blank lines)...
def canonicalize_body(body: bytes, method: str) -> bytes:
    """method is "simple" or "relaxed"."""
    body = body.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")     # lines end w CRLF

    if method == "relaxed":
        lines = body.split(b"\r\n")
        lines = [re.sub(rb"[ \t]+", b" ", line).rstrip(b" \t") for line in lines]
        body = b"\r\n".join(lines).rstrip(b"\r\n")      # dropping trailing empty line
        return body + b"\r\n" if body else b""

    raise NotImplementedError("simple body canonicalization is M1-4")


# M1-3/M1-4: canonicalize one header (relaxed: lowercase name, unfold, squash spaces)...
def canonicalize_header(name: str, value: str, method: str) -> bytes:
    if method == "relaxed":
        name = name.strip().lower()
        value = value.replace("\r", "").replace("\n", "")
        value = re.sub(r"[ \t]+", " ", value)       # runs of spaces/tabs->one space
        value = value.strip(" \t")      # trimming ends
        return f"{name}:{value}\r\n".encode("latin-1")      # str->bytes
    raise NotImplementedError("simple header canonicalization is M1-4")
########################################################################################################


def body_hash_ok(parsed: ParsedEmail, sig_tags: dict) -> bool:
    raise NotImplementedError


def build_signed_data(parsed: ParsedEmail, sig_tags: dict) -> bytes:
    """Canonical signed headers (chosen by the h tag) plus the DKIM Signature header with an empty b value."""
    raise NotImplementedError
