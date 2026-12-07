"""P4: run every module on one email."""
from .models import Verdict
from .parser import parse_eml
from .dkim_verify import verify_email
from .url_analysis import analyze_urls
from .attachment_analysis import analyze_attachments
from .sender_checks import analyze_sender

from .scoring import score
from .db import save_result


def run_email(path):
    """
    Execute the full PhishTriage pipeline and return a Verdict.
    """

    # Parse email
    parsed = parse_eml(path)

    # Run analyzers
    findings = []

    findings.extend(analyze_urls(parsed))
    findings.extend(analyze_attachments(parsed))
    findings.extend(analyze_sender(parsed))

    # DKIM verification
    dkim = verify_email(parsed)

    # Generate verdict
    verdict = score(findings, dkim)

    # Save result
    save_result(path, verdict)

    return verdict
