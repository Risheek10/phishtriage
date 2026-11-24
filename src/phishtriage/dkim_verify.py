"""P1 and P2 together: full DKIM verification, step by step."""
from .models import ParsedEmail, DkimResult


def verify_email(parsed: ParsedEmail) -> DkimResult:
    # 1 parse signature  2 body hash  3 DNS key  4 signed data  5 RSA verify
    # Record which step failed in DkimResult.failed_step.
    raise NotImplementedError
