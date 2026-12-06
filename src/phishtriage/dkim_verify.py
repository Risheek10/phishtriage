"""P1 and P2 together: full DKIM verification, step by step."""
import base64

from .models import ParsedEmail, DkimResult
from .dkim_canon import parse_dkim_signature, body_hash_ok, build_signed_data
from .dns_key import fetch_public_key, DnsKeyError
from .rsa_verify import rsa_verify_pkcs1_v15


def _verify_one(parsed: ParsedEmail, header_value: str) -> DkimResult:
    """Check ONE DKIM-Signature header. Stops at the first step that fails."""
    
    # Parse the signature tags...
    try:
        tags = parse_dkim_signature(header_value)
        
    except ValueError as exc:
        return DkimResult(status="fail", failed_step="parse", details={"error": str(exc)})

    result = DkimResult(domain=tags["d"], selector=tags["s"],
                        details={"algorithm": tags["a"], "canon": tags.get("c", "simple/simple")})


    # Body hash...
    try:
        if not body_hash_ok(parsed, tags):
            result.status, result.failed_step = "fail", "body_hash"
            return result
        
    except ValueError as exc:       #ex: rsa-sha1 or unknown c=
        result.status, result.failed_step = "fail", "parse"
        result.details["error"] = str(exc)
        return result


    # Public key from DNS...
    try:
        key = fetch_public_key(tags["s"], tags["d"])
        
    except DnsKeyError as exc:
        result.status, result.failed_step = "fail", "dns"
        result.details["error"] = str(exc)
        return result
    
    result.details["key_bits"] = key["key_bits"]
    result.details["weak_key"] = key["key_bits"] < 1024     # RFC 8301 -> at least 1024 bits

    # The exact bytes that were signed...
    signed_data = build_signed_data(parsed, tags)


    # RSA check...
    try:
        signature = base64.b64decode(tags["b"], validate=True)
        
    except ValueError:
        signature = b""
        
    if not rsa_verify_pkcs1_v15(key["n"], key["e"], signed_data, signature):
        result.status, result.failed_step = "fail", "signature"
        return result

    result.status = "pass"
    return result


def verify_email(parsed: ParsedEmail) -> DkimResult:
    """Check every DKIM signature. Pass if any passes, preferring the one matching the From domain."""
    
    if not parsed.dkim_headers:
        return DkimResult(status="none")

    try:
        results = [_verify_one(parsed, h) for h in parsed.dkim_headers]
        
    except Exception as exc:        # anything unexpected -> "error" -> never crash the pipeline
        return DkimResult(status="error", details={"error": str(exc)})

    from_domain = parsed.from_addr.split("@")[-1].lower()

    def matches_from(r: DkimResult) -> bool:
        d = r.domain.lower()
        return bool(d) and (from_domain == d or from_domain.endswith("." + d))

    passed = [r for r in results if r.status == "pass"]
    pool = passed or results
    best = next((r for r in pool if matches_from(r)), pool[0])
    best.details["signatures_checked"] = len(results)
    best.details["all_results"] = [(r.domain, r.status, r.failed_step) for r in results]
    
    return best