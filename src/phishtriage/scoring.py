"""P4: combine findings and the DKIM result into a verdict."""
from .models import Finding, DkimResult, Verdict


def score(findings: list[Finding], dkim: DkimResult) -> Verdict:
    total = sum(f.points for f in findings)

    reasons = [f.reason for f in findings]

    # DKIM contributes to score
    if dkim:
        if dkim.status == "fail":
            total += 30
            reasons.append("DKIM verification failed.")

        elif dkim.status == "error":
            total += 20
            reasons.append("DKIM verification could not be completed.")

        elif dkim.status == "none":
            total += 15
            reasons.append("No DKIM signature present.")

    total = min(total, 100)

    if total < 30:
        level = "Benign"
        action = "Allow email."

    elif total < 70:
        level = "Suspicious"
        action = "Review manually."

    else:
        level = "Malicious"
        action = "Quarantine email."

    return Verdict(
        score=total,
        level=level,
        reasons=reasons,
        suggested_action=action,
        dkim=dkim,
    )