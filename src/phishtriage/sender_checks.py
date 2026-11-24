"""P3: sender checks (From vs Reply To, display name spoofing)."""
from .models import ParsedEmail, Finding


def analyze_sender(parsed: ParsedEmail) -> list[Finding]:
    raise NotImplementedError
