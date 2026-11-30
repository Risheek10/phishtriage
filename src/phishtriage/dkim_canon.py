"""P1: DKIM parsing, canonicalization and body hash."""
import re
from .models import ParsedEmail
import base64
import hashlib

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

    if method == "simple":
        while body.endswith(b"\r\n\r\n"):   # remove empty lines at end
            body = body[:-2]
        if not body.endswith(b"\r\n"):      # end w exactly one CRLF
            body += b"\r\n"
        return body

    raise ValueError(f"Unknown canonicalization method: {method!r}")


# M1-3/M1-4: canonicalize one header (relaxed: lowercase name, unfold, squash spaces)...
def canonicalize_header(name: str, value: str, method: str) -> bytes:
    if method == "relaxed":
        name = name.strip().lower()
        value = value.replace("\r", "").replace("\n", "")
        value = re.sub(r"[ \t]+", " ", value)       # runs of spaces/tabs->one space
        value = value.strip(" \t")      # trimming ends
        return f"{name}:{value}\r\n".encode("latin-1")      # str->bytes
    
    if method == "simple":
        value = value.replace("\r\n", "\n").replace("\n", "\r\n")   # folding as CRLF
        return f"{name}:{value}\r\n".encode("latin-1")      # no changes

    raise ValueError(f"Unknown canonicalization method: {method!r}")
########################################################################################################


#def _canon_methods(sig_tags: dict) -> tuple[str, str]:
# M1-5 Body hash: compute SHA256 of canonical body and compare with bh...
def body_hash_ok(parsed: ParsedEmail, sig_tags: dict) -> bool:
    raise NotImplementedError


# M1-6 Build the signed data: select headers by h tag (bottom up for duplicates) and the DKIM header with empty b value (pair with P2)...
def build_signed_data(parsed: ParsedEmail, sig_tags: dict) -> bytes:
    """Canonical signed headers (chosen by the h tag) plus the DKIM Signature header with an empty b value."""
    raise NotImplementedError
