from email.utils import parseaddr

from phishtriage.models import Finding, ParsedEmail

BRANDS = {
    "microsoft", "google", "paypal", "apple", "amazon",
    "netflix", "chase", "rbc", "td", "scotiabank", "bmo", "cibc"
}


def _get_email_domain(addr: str) -> str:
    return addr.split("@")[-1].lower().strip() if "@" in addr else ""


def analyze_sender(parsed: ParsedEmail) -> list[Finding]:
    """Check for From vs Reply-To mismatches and display-name brand spoofing."""
    findings: list[Finding] = []

    name_in_addr, from_addr = parseaddr(parsed.from_addr or "")
    display_name = parsed.from_name or name_in_addr
    _, reply_to_addr = parseaddr(parsed.reply_to or "")

    from_domain = _get_email_domain(from_addr)
    reply_domain = _get_email_domain(reply_to_addr)

    # 1. From vs Reply-To domain mismatch
    if reply_domain and from_domain and reply_domain != from_domain:
        findings.append(
            Finding(
                module="sender_checks",
                severity="medium",
                points=20,
                reason=f"Reply-To domain ({reply_domain}) does not match From domain ({from_domain}) [T1566].",
            )
        )

    # 2. Display name brand spoofing
    lower_display = display_name.lower()
    for brand in BRANDS:
        if brand in lower_display and brand not in from_domain:
            findings.append(
                Finding(
                    module="sender_checks",
                    severity="high",
                    points=25,
                    reason=f"Display name '{display_name}' impersonates '{brand}', but sender domain is '{from_domain}' [T1566].",
                )
            )
            break

    return findings