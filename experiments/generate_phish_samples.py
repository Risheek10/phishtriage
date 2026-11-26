from __future__ import annotations
from email.message import EmailMessage
from pathlib import Path

OUT_DIR = Path("data/emails/phish")
OUT_DIR.mkdir(parents=True, exist_ok=True)


def save_eml(filename: str, msg: EmailMessage) -> None:
    (OUT_DIR / filename).write_bytes(msg.as_bytes())


def make_msg(
    from_addr: str,
    subject: str,
    text_body: str,
    html_body: str = "",
    reply_to: str = "",
    attachment: tuple[str, bytes] | None = None,
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = "analyst@company.local"
    msg["Subject"] = subject
    if reply_to:
        msg["Reply-To"] = reply_to
    msg.set_content(text_body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    if attachment:
        fname, data = attachment
        msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=fname)
    return msg


def main() -> None:
    dummy_bytes = b"BENIGN TEST PAYLOAD FOR PHISHTRIAGE LAB - NOT MALWARE"

    samples = [
        # 1. Raw IP URL
        (
            "01_raw_ip_login.eml",
            make_msg(
                from_addr="IT Helpdesk <helpdesk@corp-portal.net>",
                subject="Urgent: VPN Password Expiring",
                text_body="Reset your password here: http://192.168.1.50/vpn-login",
                html_body='<p>Reset your password: <a href="http://192.168.1.50/vpn-login">VPN Portal</a></p>',
            ),
        ),
        # 2. URL Shortener
        (
            "02_url_shortener.eml",
            make_msg(
                from_addr="Delivery Notice <notify@parcel-track.org>",
                subject="Package Held at Customs",
                text_body="Confirm your address: https://bit.ly/3xYzFakeTrack",
                html_body='<p>Confirm your address: <a href="https://bit.ly/3xYzFakeTrack">Track Package</a></p>',
            ),
        ),
        # 3. Lookalike Domain
        (
            "03_lookalike_paypal.eml",
            make_msg(
                from_addr="Billing <alerts@paypa1.com>",
                subject="Unusual Sign-In Activity",
                text_body="Verify your account at https://paypa1.com/verify",
                html_body='<p>Verify your account: <a href="https://paypa1.com/verify">Verify Now</a></p>',
            ),
        ),
        # 4. Mismatched Link Text
        (
            "04_mismatched_link_text.eml",
            make_msg(
                from_addr="Account Team <team@cloud-alerts.net>",
                subject="Action Required: Review Security Settings",
                text_body="Review your settings.",
                html_body='<p>Go to <a href="https://evil-harvest.net/auth">https://microsoft.com/security</a></p>',
            ),
        ),
        # 5. Double Extension Attachment
        (
            "05_double_extension.eml",
            make_msg(
                from_addr="Accounts Payable <ap@vendor-billing.org>",
                subject="Overdue Invoice #88412",
                text_body="Please see the attached invoice.",
                attachment=("invoice.pdf.exe", dummy_bytes),
            ),
        ),
        # 6. Macro-Enabled Office Attachment
        (
            "06_macro_office.eml",
            make_msg(
                from_addr="HR Payroll <hr@internal-benefits.net>",
                subject="Q4 Bonus Schedule",
                text_body="Enable macros to view your updated Q4 bonus breakdown.",
                attachment=("Q4_Bonus.xlsm", dummy_bytes),
            ),
        ),
        # 7. Risky Script Attachment
        (
            "07_risky_script.eml",
            make_msg(
                from_addr="System Admin <admin@patch-deploy.org>",
                subject="Mandatory Endpoint Update",
                text_body="Run the attached script to complete your workstation update.",
                attachment=("update_patch.ps1", dummy_bytes),
            ),
        ),
        # 8. Reply-To Mismatch
        (
            "08_reply_to_mismatch.eml",
            make_msg(
                from_addr="Finance Dept <billing@trusted-vendor.com>",
                reply_to="wire-transfer@attacker-inbox.net",
                subject="Updated Wire Instructions",
                text_body="Please reply directly to this email with confirmation of the wire transfer.",
            ),
        ),
        # 9. Display Name Brand Spoofing
        (
            "09_display_name_spoof.eml",
            make_msg(
                from_addr="Apple Support <alerts@random-mailer99.org>",
                subject="Your Apple ID Has Been Locked",
                text_body="Reply with your account details to unlock your Apple ID.",
            ),
        ),
        # 10. Live Demo Multi-Indicator Phish (Spoofed Sender + Lookalike Link + Macro Attachment)
        (
            "10_live_demo_phish.eml",
            make_msg(
                from_addr="Microsoft Security <alert@totally-not-ms.com>",
                reply_to="harvest@attacker-drop.net",
                subject="CRITICAL: Account Compromise Detected",
                text_body="Verify your login immediately at https://micros0ft.com/login and open the attached report.",
                html_body=(
                    '<p>Verify immediately: '
                    '<a href="https://micros0ft.com/login">https://microsoft.com/security</a></p>'
                ),
                attachment=("Security_Incident_Report.docm", dummy_bytes),
            ),
        ),
    ]

    for filename, msg in samples:
        save_eml(filename, msg)

    print(f"Generated {len(samples)} synthetic phishing .eml files in {OUT_DIR}")


if __name__ == "__main__":
    main()