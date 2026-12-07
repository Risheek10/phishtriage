"""Tests for parser.parse_eml (M1-1). Every test email is written into a
temporary folder, so no real emails are needed or committed."""
import hashlib
from phishtriage.parser import parse_eml


PHISH = (
    b'From: "PayPal Support" <Alerts@Paypa1-Secure.com>\r\n'
    b"Reply-To: collect@freemail.ru\r\n"
    b"To: taylor@example.com\r\n"
    b"Subject: Urgent: verify your account\r\n"
    b"DKIM-Signature: v=1; a=rsa-sha256; d=paypa1-secure.com; s=sel1;\r\n"
    b"\th=from:to:subject; bh=abc=; b=xyz=\r\n"
    b"MIME-Version: 1.0\r\n"
    b'Content-Type: multipart/mixed; boundary="BOUND"\r\n'
    b"\r\n"
    b"--BOUND\r\n"
    b"Content-Type: text/html\r\n"
    b"\r\n"
    b'<p>Locked.</p><a href="http://185.22.10.4/reset">https://www.paypal.com</a>\r\n'
    b"--BOUND\r\n"
    b"Content-Type: text/plain\r\n"
    b"\r\n"
    b"Or go to https://paypa1-secure.com/login now\r\n"
    b"--BOUND\r\n"
    b"Content-Type: application/octet-stream\r\n"
    b'Content-Disposition: attachment; filename="invoice.pdf.exe"\r\n'
    b"Content-Transfer-Encoding: base64\r\n"
    b"\r\n"
    b"aGVsbG8=\r\n"
    b"--BOUND--\r\n"
)


def write(tmp_path, data, name="mail.eml"):
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


def test_basic_fields(tmp_path):
    e = parse_eml(write(tmp_path, PHISH))
    assert e.from_addr == "alerts@paypa1-secure.com"
    assert e.reply_to == "collect@freemail.ru"
    assert e.subject == "Urgent: verify your account"


def test_headers_keep_original_order_and_folding(tmp_path):
    e = parse_eml(write(tmp_path, PHISH))
    names = [name for name, _ in e.raw_headers]
    assert names[:5] == ["From", "Reply-To", "To", "Subject", "DKIM-Signature"]
    # folded line kept exactly -> including the CRLF + tab
    assert e.dkim_headers == [" v=1; a=rsa-sha256; d=paypa1-secure.com; s=sel1;\r\n"
                              "\th=from:to:subject; bh=abc=; b=xyz="]


def test_raw_body_is_exact_bytes(tmp_path):
    e = parse_eml(write(tmp_path, PHISH))
    assert e.raw_body == PHISH.split(b"\r\n\r\n", 1)[1]


def test_urls_with_hidden_link_text(tmp_path):
    e = parse_eml(write(tmp_path, PHISH))
    assert {"text": "https://www.paypal.com", "href": "http://185.22.10.4/reset"} in e.urls
    assert {"text": "", "href": "https://paypa1-secure.com/login"} in e.urls


def test_attachment_hashed_not_opened(tmp_path):
    e = parse_eml(write(tmp_path, PHISH))
    assert e.attachments == [{
        "filename": "invoice.pdf.exe",
        "content_type": "application/octet-stream",
        "sha256": hashlib.sha256(b"hello").hexdigest(),
        "size": 5,
    }]


def test_lf_only_line_endings(tmp_path):
    data = b"From: a@b.com\nSubject: hi\n\nbody line\n"
    e = parse_eml(write(tmp_path, data))
    assert e.subject == "hi"
    assert e.raw_body == b"body line\n"


def test_no_reply_to_no_dkim(tmp_path):
    data = b"From: a@b.com\r\nSubject: plain\r\n\r\nhello\r\n"
    e = parse_eml(write(tmp_path, data))
    assert e.reply_to is None
    assert e.dkim_headers == []
    assert e.urls == []
    assert e.attachments == []


def test_headers_only_no_body(tmp_path):
    e = parse_eml(write(tmp_path, b"From: a@b.com\r\nSubject: x\r\n"))
    assert e.raw_body == b""
    assert e.subject == "x"