"""P1 / M1-7: edge-case tests for DKIM tag parsing, canonicalization, body hash and signed data."""
import base64
import hashlib
import pytest

from phishtriage.models import ParsedEmail
from phishtriage.dkim_canon import (
    parse_dkim_signature,
    canonicalize_body,
    canonicalize_header,
    body_hash_ok,
    build_signed_data,
    _canon_methods,
)


def _bh(data: bytes) -> str:
    """Helper: base64(SHA-256(data)), the same format as the bh= tag."""
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


################ parse_dkim_signature (M1-2) ################
def test_tags_folding_whitespace_removed():
    value = " v=1; a=rsa-sha256; d=example.com; s=sel;\r\n\th=from:to; bh=abc\r\n def=; b=xy\r\n z"
    tags = parse_dkim_signature(value)
    assert tags["bh"] == "abcdef="
    assert tags["b"] == "xyz"
    assert tags["h"] == "from:to"


def test_tags_missing_required_raises():
    with pytest.raises(ValueError):
        parse_dkim_signature("v=1; a=rsa-sha256; d=example.com")   # no s, h, bh, b


def test_tags_duplicate_raises():
    with pytest.raises(ValueError):
        parse_dkim_signature("v=1; a=rsa-sha256; d=a.com; d=b.com; s=s; h=from; bh=x; b=y")


################ canonicalize_body (M1-3 / M1-4) ################
def test_relaxed_body_trailing_blank_lines():
    assert canonicalize_body(b"Hi\r\n\r\n\r\n", "relaxed") == b"Hi\r\n"


def test_relaxed_body_tabs_and_spaces():
    assert canonicalize_body(b"a \t b  \r\nc\t\r\n", "relaxed") == b"a b\r\nc\r\n"


def test_relaxed_body_empty():
    assert canonicalize_body(b"", "relaxed") == b""
    assert canonicalize_body(b"\r\n\r\n", "relaxed") == b""


def test_simple_body_trailing_blank_lines():
    assert canonicalize_body(b"Hi\r\n\r\n\r\n", "simple") == b"Hi\r\n"


def test_simple_body_keeps_whitespace():
    assert canonicalize_body(b"a \t b \r\n", "simple") == b"a \t b \r\n"


def test_simple_body_empty_is_one_crlf():
    assert canonicalize_body(b"", "simple") == b"\r\n"


def test_body_lf_only_becomes_crlf():
    assert canonicalize_body(b"a\nb\n", "simple") == b"a\r\nb\r\n"


def test_body_unknown_method_raises():
    with pytest.raises(ValueError):
        canonicalize_body(b"x", "fancy")


################ canonicalize_header (M1-3 / M1-4) ################
def test_relaxed_header_folded():
    out = canonicalize_header("Subject", " Hello\r\n\tWorld  ", "relaxed")
    assert out == b"subject:Hello World\r\n"


def test_relaxed_header_name_lowercase_and_trim():
    assert canonicalize_header("From ", "  a@b.com ", "relaxed") == b"from:a@b.com\r\n"


def test_simple_header_unchanged():
    assert canonicalize_header("Subject", " Hi  there", "simple") == b"Subject: Hi  there\r\n"


def test_header_unknown_method_raises():
    with pytest.raises(ValueError):
        canonicalize_header("From", " a", "fancy")


################ c= defaults ################
def test_canon_methods_defaults():
    assert _canon_methods({}) == ("simple", "simple")
    assert _canon_methods({"c": "relaxed"}) == ("relaxed", "simple")
    assert _canon_methods({"c": "Relaxed/Relaxed"}) == ("relaxed", "relaxed")


################ body_hash_ok (M1-5) ################
def test_body_hash_ok_and_tamper():
    tags = {"a": "rsa-sha256", "c": "relaxed/relaxed", "bh": _bh(b"Hello\r\n")}
    assert body_hash_ok(ParsedEmail(path="x", raw_body=b"Hello  \r\n\r\n"), tags) is True
    assert body_hash_ok(ParsedEmail(path="x", raw_body=b"Hellp\r\n"), tags) is False


def test_body_hash_l_tag_ignores_appended_content():
    
    # l= only covers the first 7 bytes, so text added after them still passes (known DKIM weakness)
    tags = {"a": "rsa-sha256", "c": "relaxed/relaxed", "bh": _bh(b"Hello\r\n"), "l": "7"}
    assert body_hash_ok(ParsedEmail(path="x", raw_body=b"Hello\r\nEVIL LINK\r\n"), tags) is True


def test_body_hash_rejects_rsa_sha1():
    tags = {"a": "rsa-sha1", "bh": "x"}
    with pytest.raises(ValueError):
        body_hash_ok(ParsedEmail(path="x", raw_body=b"Hi\r\n"), tags)


################ build_signed_data (M1-6) ################
DKIM_VALUE = (" v=1; a=rsa-sha256; c=relaxed/relaxed; d=x.com; s=s1;"
              " h=subject:subject:from:cc; bh=AAA; b=SIG\r\n\tVALUE")


def _email():
    return ParsedEmail(path="x", raw_headers=[
        ("From", " a@x.com"),
        ("Subject", " one"),
        ("Subject", " two"),
        ("DKIM-Signature", DKIM_VALUE),
    ])


def test_signed_data_bottom_up_and_empty_b():
    data = build_signed_data(_email(), parse_dkim_signature(DKIM_VALUE))
    expected = (b"subject:two\r\n"
                b"subject:one\r\n"
                b"from:a@x.com\r\n"
                b"dkim-signature:v=1; a=rsa-sha256; c=relaxed/relaxed; d=x.com; s=s1;"
                b" h=subject:subject:from:cc; bh=AAA; b=")
    assert data == expected


def test_signed_data_changes_if_header_tampered():
    original = build_signed_data(_email(), parse_dkim_signature(DKIM_VALUE))
    e = _email()
    e.raw_headers[2] = ("Subject", " URGENT: verify your account")
    assert build_signed_data(e, parse_dkim_signature(DKIM_VALUE)) != original