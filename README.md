# PhishTriage

**PhishTriage** is our final project for **COMP-4670 (Network Security) at the University of Windsor**. It is a local Python tool that takes a .eml file, verifies its DKIM signature, and scans the email for common phishing signs. Instead of just blocking an email without saying why, it gives a score from 0 to 100 and lists the exact reasons it was flagged in a Streamlit web app.

For the cryptography part, we implemented RFC 6376 DKIM verification ourselves instead of importing a pre-built DKIM library. We only used dnspython to fetch the public key from DNS and Python's cryptography library for the base RSA verification math.

## Team Members:

Taylor Moss (P1): .eml parsing, extracting headers/links/attachments, and RFC 6376 canonicalization

Katie Yip (P2): DKIM-Signature parsing, live DNS public key lookup, SHA-256 body hash, and RSA verification

Risheek Jayakumar (P3): URL, attachment, and sender checks, synthetic phishing dataset, and the tampering test script

Naz Serrano (P4): Risk scoring engine, SQLite database logging, and the Streamlit dashboard

## What It Does

When you upload a .eml file in the dashboard, src/phishtriage/pipeline.py runs it through four steps:

Parsing (parser.py): Reads the raw .eml file and pulls out headers, body text, HTML links, and attachment names.

DKIM Verification (dkim_verify.py, rsa_verify.py): Reads the DKIM-Signature header, looks up the sender's public key in DNS, checks the body hash, and verifies the RSA signature. If it fails, it tells you whether it failed at body_hash or signature.

Content and Sender Checks (url_analysis.py, attachment_analysis.py, sender_checks.py): Even if an email passes DKIM, an attacker can still send phishing emails from a lookalike domain. Module 3 checks for raw IP links, URL shorteners, lookalike domains, mismatched link text, double extensions (like .pdf.exe), macro files, scripts, Reply-To mismatches, and display-name spoofing.

Scoring and Dashboard (pipeline.py, db.py, app/dashboard.py): Combines the DKIM result and Module 3 flags into a 0–100 score (Benign, Suspicious, or Malicious), saves the result to a local SQLite database, and displays everything in Streamlit.

## Project Files

```text
phishtriage/
├── app/dashboard.py                    # Streamlit UI
├── data/emails/phish/                  # 10 synthetic phishing .eml files
├── src/phishtriage/
│   ├── parser.py                       # P1
│   ├── dkim_verify.py                  # P2
│   ├── rsa_verify.py                   # P2
│   ├── url_analysis.py                 # P3
│   ├── attachment_analysis.py          # P3
│   ├── sender_checks.py                # P3
│   ├── pipeline.py                     # Main pipeline + scoring
│   └── db.py                           # P4 SQLite storage
└── tests/                              # pytest unit tests (60+ tests)
```

## Setup

Requires Python 3.10+ and an internet connection (for live DNS lookups).

git clone https://github.com/Risheek10/phishtriage
cd phishtriage
pip install -r requirements.txt


Main packages used: streamlit, pandas, dnspython, cryptography, and pytest.

## How to Run

Make sure src is in your **PYTHONPATH** when running Streamlit.

Windows (PowerShell):

$env:PYTHONPATH="src"
py -m streamlit run app/dashboard.py


macOS / Linux:

PYTHONPATH=src streamlit run app/dashboard.py


Open http://localhost:8501 in your browser and upload a .eml file.

## Testing

You don't need real phishing emails to test the dashboard. We included 10 synthetic .eml files in data/emails/phish/:

01 through 09 each test one specific rule (like Reply-To mismatch, display-name spoofing, or a risky attachment).

10_live_demo_phish.eml combines multiple tricks and scores 100 (Malicious).

## To run the unit tests:

pytest


All 60+ tests should pass.

## Limitations and Future Work

Live DKIM checks need an active internet connection for DNS lookups.

Very old .eml files can fail DKIM if the sender already rotated or deleted their old DNS public key.

Right now the tool only checks DKIM and doesn't check SPF or DMARC.

Implement an entire inbox scan instead of manually uploading a single .eml file.
