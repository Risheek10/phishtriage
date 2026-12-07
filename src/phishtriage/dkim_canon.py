"""P1: DKIM parsing, canonicalization and body hash."""
import re
from .models import ParsedEmail
import base64
import hashlib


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


# M1-5/M1-6: read c= -> (header method, body method)...
def _canon_methods(sig_tags: dict) -> tuple[str, str]:
    """c= is 'header/body'. Missing c= means simple/simple. If only one is given, body is simple."""
    parts = sig_tags.get("c", "simple/simple").lower().split("/")
    header_method = parts[0]
    body_method = parts[1] if len(parts) > 1 else "simple"
    return header_method, body_method


# M1-5: body hash -> canonicalize body, SHA-256, base64, compare with bh=...
def body_hash_ok(parsed: ParsedEmail, sig_tags: dict) -> bool:
    if sig_tags.get("a", "").lower() != "rsa-sha256":
        raise ValueError(f"Unsupported DKIM algorithm: {sig_tags.get('a')!r}")

    _, body_method = _canon_methods(sig_tags)
    canonical = canonicalize_body(parsed.raw_body, body_method)

    if "l" in sig_tags:     # opt body len limit
        canonical = canonical[:int(sig_tags["l"])]

    computed = base64.b64encode(hashlib.sha256(canonical).digest()).decode()
    return computed == sig_tags["bh"]


# M1-6: find the raw DKIM-Signature header that these tags came from...
def _find_dkim_header(parsed: ParsedEmail, sig_tags: dict) -> tuple[str, str]:
    """Returns (name, value) of the DKIM-Signature header whose b= matches sig_tags."""
    for name, value in parsed.raw_headers:
        if name.strip().lower() == "dkim-signature":
            if parse_dkim_signature(value).get("b") == sig_tags["b"]:
                return name, value
    raise ValueError("DKIM-Signature header not found")


# M1-6: build the exact bytes the sender signed (h= headers + DKIM header with empty b=)...
def build_signed_data(parsed: ParsedEmail, sig_tags: dict) -> bytes:
    """Canonical signed headers (chosen by the h tag) plus the DKIM Signature header with an empty b value."""
    header_method, _ = _canon_methods(sig_tags)

    # every pos of each header name -> top to bottom
    positions = {}
    for i, (name, value) in enumerate(parsed.raw_headers):
        positions.setdefault(name.strip().lower(), []).append(i)

    out = b""
    for wanted in sig_tags["h"].split(":"):
        wanted = wanted.strip().lower()
        if positions.get(wanted):
            i = positions[wanted].pop()
            name, value = parsed.raw_headers[i]
            out += canonicalize_header(name, value, header_method)

    # DKIM signature header w the b= value removed
    dkim_name, dkim_value = _find_dkim_header(parsed, sig_tags)
    dkim_value = re.sub(r"(^|;)(\s*b\s*=)[^;]*", r"\1\2", dkim_value)
    out += canonicalize_header(dkim_name, dkim_value, header_method)[:-2]   # drop ending \r\n
    return out