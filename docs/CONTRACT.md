# Interface contract
Agree on this on day 2, then do not change without telling everyone.
All shared data types live in src/phishtriage/models.py.

## Data types
- ParsedEmail: path, raw_headers (list of (name, value) in original order), raw_body (bytes), from_addr, from_name (display name, "" if none), reply_to, subject, urls (list of {text, href}), attachments (list of {filename, content_type, sha256, size}), dkim_headers (list of raw DKIM Signature header values)
- DkimResult: status ("pass", "fail", "none", "error"), failed_step (None, "parse", "body_hash", "dns", "signature"), domain, selector, details (dict with anything useful for the dashboard)
- Finding: module, severity ("info", "low", "medium", "high"), points (int, added to risk), reason (plain English sentence)
- Verdict: score (0 to 100), level ("Benign", "Suspicious", "Malicious"), reasons (list of str), suggested_action (str), dkim (DkimResult)

## Functions
- parser.parse_eml(path) -> ParsedEmail                                   (P1)
- dkim_canon.parse_dkim_signature(value) -> dict of tags                  (P1)
- dkim_canon.canonicalize_body(body, method) -> bytes                     (P1)
- dkim_canon.canonicalize_header(name, value, method) -> bytes            (P1)
- dkim_canon.body_hash_ok(parsed, sig_tags) -> bool                       (P1)
- dkim_canon.build_signed_data(parsed, sig_tags) -> bytes                 (P1 with P2)
- dns_key.fetch_public_key(selector, domain) -> dict(n, e, key_bits)      (P2)
- rsa_verify.rsa_verify_pkcs1_v15(n, e, message, signature) -> bool       (P2)
- dkim_verify.verify_email(parsed) -> DkimResult                          (P1 and P2 together)
- url_analysis.analyze_urls(parsed) -> list[Finding]                      (P3)
- attachment_analysis.analyze_attachments(parsed) -> list[Finding]        (P3)
- sender_checks.analyze_sender(parsed) -> list[Finding]                   (P3)
- scoring.score(findings, dkim) -> Verdict                                (P4)
- pipeline.run_email(path) -> Verdict                                     (P4)
- db.init_db(), db.save_result(path, verdict), db.list_results()          (P4)
