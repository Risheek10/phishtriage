from phishtriage.models import Finding, ParsedEmail

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".jse", ".wsf", ".hta", ".iso", ".img", ".lnk", ".msi", ".dll"
}

MACRO_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm"
}

BENIGN_DECOY_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"
}


def analyze_attachments(parsed: ParsedEmail) -> list[Finding]:
    """Flag double extensions, macro-enabled Office files, and risky executables/scripts."""
    findings: list[Finding] = []

    for att in parsed.attachments or []:
        filename = (att.get("filename") or "").strip()
        sha256 = (att.get("sha256") or "unknown").strip()
        lower_name = filename.lower()
        parts = lower_name.split(".")

        if len(parts) < 2:
            continue

        final_ext = f".{parts[-1]}"

        # 1. Double extension check (e.g., invoice.pdf.exe)
        if len(parts) >= 3:
            second_last_ext = f".{parts[-2]}"
            if second_last_ext in BENIGN_DECOY_EXTENSIONS and final_ext in (RISKY_EXTENSIONS | MACRO_EXTENSIONS):
                findings.append(
                    Finding(
                        module="attachment_analysis",
                        severity="high",
                        points=35,
                        reason=f"Attachment '{filename}' (SHA256: {sha256[:12]}...) uses a deceptive double extension ending in {final_ext} [T1036.007].",
                    )
                )

        # 2. Macro-enabled Office file check
        if final_ext in MACRO_EXTENSIONS:
            findings.append(
                Finding(
                    module="attachment_analysis",
                    severity="high",
                    points=30,
                    reason=f"Attachment '{filename}' (SHA256: {sha256[:12]}...) is a macro-enabled Office file ({final_ext}) [T1566.001].",
                )
            )

        # 3. Risky executable/script extension check
        elif final_ext in RISKY_EXTENSIONS:
            findings.append(
                Finding(
                    module="attachment_analysis",
                    severity="high",
                    points=30,
                    reason=f"Attachment '{filename}' (SHA256: {sha256[:12]}...) has a high-risk executable or script extension ({final_ext}) [T1566.001].",
                )
            )

    return findings