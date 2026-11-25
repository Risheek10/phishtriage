import ipaddress
import re
from difflib import SequenceMatcher
from urllib.parse import urlparse

from phishtriage.models import Finding, ParsedEmail

BRANDS = {
    "microsoft", "google", "paypal", "apple", "amazon",
    "netflix", "chase", "rbc", "td", "scotiabank", "bmo", "cibc"
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"
}


def _extract_domain(url: str) -> str:
    parsed = urlparse(url if "://" in url else f"http://{url}")
    return (parsed.hostname or "").lower().strip(".")


def analyze_urls(parsed: ParsedEmail) -> list[Finding]:
    """Analyze extracted URLs for raw IPs, shorteners, lookalikes, and text mismatches."""
    findings: list[Finding] = []

    for link in parsed.urls or []:
        href = (link.get("href") or "").strip()
        text = (link.get("text") or "").strip()
        domain = _extract_domain(href)
        if not domain:
            continue

        # 1. Raw IP address check
        try:
            ipaddress.ip_address(domain)
            findings.append(
                Finding(
                    module="url_analysis",
                    severity="high",
                    points=30,
                    reason=f"Link uses a raw IP address ({domain}) instead of a domain name [T1566.002].",
                )
            )
            continue
        except ValueError:
            pass

        # 2. URL shortener check
        if domain in SHORTENERS:
            findings.append(
                Finding(
                    module="url_analysis",
                    severity="medium",
                    points=15,
                    reason=f"Link uses a URL shortener ({domain}) that hides the final destination [T1566.002].",
                )
            )

        # 3. Lookalike / typosquatting brand check
        base_name = domain.split(".")[-2] if "." in domain else domain
        for brand in BRANDS:
            if base_name == brand:
                continue
            similarity = SequenceMatcher(None, base_name, brand).ratio()
            if similarity >= 0.80:
                findings.append(
                    Finding(
                        module="url_analysis",
                        severity="high",
                        points=30,
                        reason=f"Domain '{domain}' closely resembles '{brand}' ({similarity:.0%} match) [T1566.002].",
                    )
                )
                break

        # 4. Mismatched link text (when visible text looks like a URL)
        if re.match(r"^(https?://|www\.)", text, re.IGNORECASE):
            text_domain = _extract_domain(text)
            if text_domain and text_domain != domain:
                findings.append(
                    Finding(
                        module="url_analysis",
                        severity="high",
                        points=25,
                        reason=f"Visible link text claims '{text_domain}', but actually points to '{domain}' [T1566.002].",
                    )
                )

    return findings