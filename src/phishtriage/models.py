"""Shared data types. See docs/CONTRACT.md. Do not change without telling the team."""
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Finding:
    module: str
    severity: str          # "info", "low", "medium", "high"
    points: int            # added to the risk score
    reason: str            # one plain English sentence


@dataclass
class ParsedEmail:
    path: str
    raw_headers: list = field(default_factory=list)   # list of (name, value), original order
    raw_body: bytes = b""
    from_addr: str = ""
    from_name: str = ""
    reply_to: Optional[str] = None
    subject: str = ""
    urls: list = field(default_factory=list)          # {"text": ..., "href": ...}
    attachments: list = field(default_factory=list)   # {"filename", "content_type", "sha256", "size"}
    dkim_headers: list = field(default_factory=list)  # raw DKIM Signature header values


@dataclass
class DkimResult:
    status: str = "none"                  # "pass", "fail", "none", "error"
    failed_step: Optional[str] = None     # None, "parse", "body_hash", "dns", "signature"
    domain: str = ""
    selector: str = ""
    details: dict = field(default_factory=dict)


@dataclass
class Verdict:
    score: int
    level: str                            # "Benign", "Suspicious", "Malicious"
    reasons: list = field(default_factory=list)
    suggested_action: str = ""
    dkim: Optional[DkimResult] = None
