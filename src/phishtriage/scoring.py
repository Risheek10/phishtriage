"""P4: combine findings and the DKIM result into a verdict."""
from .models import Finding, DkimResult, Verdict


def score(findings: list[Finding], dkim: DkimResult) -> Verdict:
    raise NotImplementedError
