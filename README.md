# PhishTriage

Phishing email triage pipeline with our own DKIM signature verifier.
Course project (Option 2), deadline Dec 9.

## Setup
    python -m venv venv
    source venv/bin/activate        # Windows: venv\Scripts\activate
    pip install -r requirements.txt
    pytest

## Run the dashboard
    streamlit run app/dashboard.py

## Folders
- src/phishtriage : the code, one file per module (see docs/CONTRACT.md)
- app : Streamlit dashboard
- tests : unit tests
- experiments : tamper test and weak key experiment scripts
- data/emails : real (not committed), phish, legit
- docs : contract, workflow, report outline
- results : evaluation output

## Who owns what
- P1: parser.py, dkim_canon.py (canonicalization, body hash)
- P2: dns_key.py, rsa_verify.py, weak key experiment
- P3: url_analysis.py, attachment_analysis.py, sender_checks.py, tamper experiment
- P4: scoring.py, db.py, pipeline.py, dashboard, evaluation
