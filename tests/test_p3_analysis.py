from phishtriage.attachment_analysis import analyze_attachments
from phishtriage.models import ParsedEmail
from phishtriage.sender_checks import analyze_sender
from phishtriage.url_analysis import analyze_urls


def _make_email(**overrides) -> ParsedEmail:
    defaults = dict(
        path="fake.eml",
        raw_headers=[],
        raw_body=b"",
        from_addr="John Doe <john@example.com>",
        reply_to="",
        subject="Test",
        urls=[],
        attachments=[],
        dkim_headers=[],
    )
    defaults.update(overrides)
    return ParsedEmail(**defaults)


def test_url_analysis_flags_all_patterns():
    email = _make_email(
        urls=[
            {"href": "http://192.168.1.50/login", "text": "Login"},
            {"href": "https://bit.ly/3xyz", "text": "Track package"},
            {"href": "https://paypa1.com/verify", "text": "Verify"},
            {"href": "https://evil-site.com/auth", "text": "https://microsoft.com/security"},
            {"href": "https://google.com", "text": "Google"},
        ]
    )
    findings = analyze_urls(email)
    reasons = " ".join(f.reason for f in findings)

    assert len(findings) == 4
    assert "raw IP address" in reasons
    assert "URL shortener" in reasons
    assert "closely resembles 'paypal'" in reasons
    assert "actually points to 'evil-site.com'" in reasons


def test_attachment_analysis_flags_risky_files():
    email = _make_email(
        attachments=[
            {"filename": "invoice.pdf.exe", "content_type": "application/octet-stream", "sha256": "abc123def456", "size": 1024},
            {"filename": "report.docm", "content_type": "application/vnd.ms-word", "sha256": "999888777666", "size": 2048},
            {"filename": "notes.pdf", "content_type": "application/pdf", "sha256": "111222333444", "size": 512},
        ]
    )
    findings = analyze_attachments(email)
    reasons = " ".join(f.reason for f in findings)

    assert len(findings) == 3  # double_extension + risky_file_type for .pdf.exe, plus macro for .docm
    assert "deceptive double extension" in reasons
    assert "macro-enabled Office file" in reasons
    assert "notes.pdf" not in reasons


def test_sender_checks_flags_spoofing_and_reply_mismatch():
    email = _make_email(
        from_addr="Microsoft Security <alert@totally-not-ms.com>",
        reply_to="scammer@attacker.net",
    )
    findings = analyze_sender(email)
    reasons = " ".join(f.reason for f in findings)

    assert len(findings) == 2
    assert "Reply-To domain" in reasons
    assert "impersonates 'microsoft'" in reasons


def test_clean_email_produces_no_findings():
    email = _make_email(
        from_addr="Microsoft Support <support@microsoft.com>",
        reply_to="noreply@microsoft.com",
        urls=[{"href": "https://microsoft.com/help", "text": "https://microsoft.com/help"}],
        attachments=[{"filename": "receipt.pdf", "content_type": "application/pdf", "sha256": "aaa", "size": 100}],
    )
    assert analyze_urls(email) == []
    assert analyze_attachments(email) == []
    assert analyze_sender(email) == []