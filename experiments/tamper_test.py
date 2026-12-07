from __future__ import annotations

import csv
import sys
from pathlib import Path

from phishtriage.dkim_verify import verify_email
from phishtriage.parser import parse_eml

RESULTS_DIR = Path("results")
RESULTS_DIR.mkdir(exist_ok=True)


def flip_one_char(data: bytes, index: int) -> bytes:
    """Change a single ASCII character at the given byte index."""
    orig = data[index]
    replacement = ord("X") if orig != ord("X") else ord("Y")
    return data[:index] + bytes([replacement]) + data[index + 1 :]


def tamper_body(raw: bytes) -> bytes:
    """Modify 1 character in the email body (after the header/body split)."""
    sep = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
    idx = raw.find(sep)
    if idx == -1:
        raise ValueError("Could not find header/body separator in email.")
    body_start = idx + len(sep)
    # Find the first printable letter in the body to flip
    for i in range(body_start, len(raw)):
        if 65 <= raw[i] <= 122:
            return flip_one_char(raw, i)
    return flip_one_char(raw, body_start)


def tamper_subject(raw: bytes) -> bytes:
    """Modify 1 character in the Subject header value."""
    lower = raw.lower()
    subj_idx = lower.find(b"\nsubject:")
    if subj_idx == -1:
        subj_idx = lower.find(b"subject:")
    if subj_idx == -1:
        raise ValueError("Could not find Subject header in email.")

    colon_idx = raw.find(b":", subj_idx)
    # Flip the first letter after "Subject: "
    for i in range(colon_idx + 1, min(colon_idx + 100, len(raw))):
        if 65 <= raw[i] <= 122:
            return flip_one_char(raw, i)
    raise ValueError("Subject header had no characters to flip.")


def run_test(eml_path: Path) -> None:
    raw = eml_path.read_bytes()

    body_path = RESULTS_DIR / "tampered_body.eml"
    subj_path = RESULTS_DIR / "tampered_subject.eml"
    body_path.write_bytes(tamper_body(raw))
    subj_path.write_bytes(tamper_subject(raw))

    cases = [
        ("original", eml_path, "pass"),
        ("body_tampered", body_path, "fail (body_hash)"),
        ("subject_tampered", subj_path, "fail (signature)"),
    ]

    rows = []
    for label, path, expected in cases:
        try:
            parsed = parse_eml(str(path))
            res = verify_email(parsed)
            actual = f"{res.status} ({res.failed_step})" if res.failed_step else res.status
        except NotImplementedError:
            actual = "pending (P1/P2 not merged yet)"
        except Exception as exc:
            actual = f"error: {exc}"

        rows.append({"case": label, "expected": expected, "actual": actual})
        print(f"{label:18} | expected: {expected:18} | actual: {actual}")

    out_csv = RESULTS_DIR / "tamper_results.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["case", "expected", "actual"])
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nSaved results to {out_csv}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python experiments/tamper_test.py <path_to_real_signed_eml>")
        sys.exit(1)
    run_test(Path(sys.argv[1]))