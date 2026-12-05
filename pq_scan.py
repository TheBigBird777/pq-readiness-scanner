#!/usr/bin/env python3
"""pq-readiness-scanner: find quantum-vulnerable cryptography in a codebase.

Scans source and config files for algorithms that Shor's algorithm breaks
(RSA, ECC, DH, DSA), and maps each finding to its NIST post-quantum
replacement (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA).
Classically broken hashes (MD5, SHA-1) are reported under their own
"BROKEN (classical)" label — they are not quantum findings. AES-128 is
informational only: NIST IR 8547 does not treat it as a vulnerability.

Usage: python3 pq_scan.py <path> [--json]
Stdlib only. Exit code 1 when any CRITICAL, HIGH, or BROKEN (classical)
finding exists. INFO findings never affect the exit code.
"""
import json
import os
import re
import sys

TIMELINE = "Deprecated after 2030, disallowed after 2035 (NIST IR 8547)."

# (pattern, algorithm, severity, replacement, note)
RULES = [
    (r"\bRSA\b|BEGIN RSA (PRIVATE|PUBLIC) KEY|rsa_encrypt|PKCS1", "RSA",
     "CRITICAL",
     "ML-KEM-768 (FIPS 203) for key exchange; ML-DSA-65 (FIPS 204) for "
     "signatures; SLH-DSA (FIPS 205) as the conservative hash-based option",
     "Shor's algorithm factors the modulus; broken outright by a CRQC. " + TIMELINE),
    (r"\bECDSA\b|\bECDH\b|secp256[kr]1|prime256v1|nistp(256|384|521)|BEGIN EC (PRIVATE|PUBLIC) KEY",
     "Elliptic-curve (ECDSA/ECDH)", "CRITICAL",
     "ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204); hybrid X25519MLKEM768 for TLS",
     "Shor's algorithm solves the discrete log on the curve. " + TIMELINE),
    (r"\bEd25519\b|\bEd448\b|\bX25519\b|\bX448\b|Curve25519",
     "Elliptic-curve (Ed/X25519)", "CRITICAL",
     "ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204); hybrid X25519MLKEM768 for TLS",
     "Modern but still elliptic-curve: Shor breaks it the same way. " + TIMELINE),
    (r"\bDiffie-Hellman\b|\bDHE\b|modp(2048|3072|4096)|\bdhparam\b",
     "Diffie-Hellman (finite field)", "CRITICAL",
     "ML-KEM-768 (FIPS 203); hybrid X25519MLKEM768 for TLS",
     "Shor's algorithm solves finite-field discrete logs. " + TIMELINE),
    # The lookbehinds stop ML-DSA / SLH-DSA (the PQ replacements) matching
    # as classical DSA: the hyphen is a word boundary, so plain \bDSA\b hits them.
    (r"(?<!ML-)(?<!SLH-)(?<!ML_)(?<!SLH_)\bDSA\b|BEGIN DSA (PRIVATE|PUBLIC) KEY", "DSA",
     "CRITICAL", "ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) as the conservative option",
     "Discrete-log based; broken by Shor. " + TIMELINE),
    (r"\bMD5\b|\bmd5\s*\(", "MD5", "BROKEN (classical)", "SHA-384 or SHA3-256",
     "Classically broken for collisions — not a quantum finding; never use for integrity."),
    (r"\bSHA-?1\b|\bsha1\s*\(", "SHA-1", "BROKEN (classical)", "SHA-384 or SHA3-256",
     "Classically collision-broken (SHAttered) — not a quantum finding. Deprecated now; "
     "disallowed in FIPS-validated modules after 2030 (NIST IR 8547 Table 8)."),
    (r"AES[-_ ]?128|aes-128-(gcm|cbc|ctr)", "AES-128", "INFO", "AES-256 (CNSA 2.0 only)",
     "Not quantum-broken: NIST IR 8547 Table 6 puts AES-128 in Category 1 and NIST does "
     "not expect to transition away from it. Only CNSA 2.0 (US national security systems) "
     "requires AES-256."),
    (r"TLSv1\.[01]\b|SSLv(2|3)\b", "Legacy TLS/SSL", "HIGH",
     "TLS 1.3 with hybrid ML-KEM key exchange (X25519MLKEM768)",
     "Old protocol versions pin weak key exchange; harvest-now-decrypt-later applies."),
]

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
MAX_FILE = 2_000_000


def scan_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            text = fh.read(MAX_FILE)
    except OSError:
        return []
    findings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for pattern, algo, severity, replacement, note in RULES:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append({
                    "file": path, "line": lineno, "algorithm": algo,
                    "severity": severity, "replacement": replacement,
                    "note": note, "evidence": line.strip()[:120],
                })
    return findings


def scan(root):
    findings = []
    if os.path.isfile(root):
        return scan_file(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            findings.extend(scan_file(os.path.join(dirpath, name)))
    return findings


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 2
    findings = scan(args[0])
    order = {"CRITICAL": 0, "HIGH": 1, "BROKEN (classical)": 2, "INFO": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["file"], f["line"]))
    if "--json" in sys.argv:
        print(json.dumps(findings, indent=2))
    else:
        if not findings:
            print("No quantum-vulnerable cryptography found. (Still review by hand.)")
        for f in findings:
            print(f"[{f['severity']}] {f['algorithm']}  {f['file']}:{f['line']}")
            print(f"    found: {f['evidence']}")
            print(f"    fix:   {f['replacement']}")
            print(f"    why:   {f['note']}")
        counts = {}
        for f in findings:
            if f["severity"] != "INFO":  # INFO is reported, never counted as a vulnerability
                counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        print("\nSummary:", ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "clean")
        info = sum(1 for f in findings if f["severity"] == "INFO")
        if info:
            print(f"Informational: {info} finding(s) (not vulnerabilities; "
                  "they do not affect the exit code).")
        print("Harvest-now-decrypt-later: anything encrypted with RSA/ECC today can be "
              "recorded and decrypted once a cryptographically relevant quantum computer exists.")
    return 1 if any(f["severity"] in ("CRITICAL", "HIGH", "BROKEN (classical)")
                    for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
