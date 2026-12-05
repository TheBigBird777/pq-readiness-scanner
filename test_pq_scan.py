#!/usr/bin/env python3
"""Tests for pq_scan.py — plain asserts, run: python3 test_pq_scan.py"""
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pq_scan


def scan_text(text):
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
        fh.write(text)
        path = fh.name
    try:
        return pq_scan.scan_file(path)
    finally:
        os.unlink(path)


def exit_code_for(text):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "sample.txt"), "w") as fh:
            fh.write(text)
        return subprocess.run(
            [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                          "pq_scan.py"), d],
            capture_output=True).returncode


# 1. False-positive fixture: innocent words must produce ZERO findings.
innocent = "conversation universal Rebecca eccentric dhcp\n"
assert scan_text(innocent) == [], scan_text(innocent)

# 2. One "ecdsa" mention: exactly ONE finding (ECDSA), never a second DSA one.
findings = scan_text("we use ecdsa for signing\n")
assert len(findings) == 1, findings
assert "ECDSA" in findings[0]["algorithm"], findings
assert all(f["algorithm"] != "DSA" for f in findings), findings

# 2b. The PQ replacements themselves must never be flagged: ML-DSA and
# SLH-DSA are FIPS 204 / FIPS 205, not classical DSA.
for text in ("sig = ml_dsa.sign(sk, msg)  # ML-DSA-65 (FIPS 204)\n",
             "use SLH-DSA (FIPS 205) for firmware\n",
             "algo = 'slh_dsa_sha2_128s'\n", "ML-DSA-87\n"):
    assert scan_text(text) == [], (text, scan_text(text))
    assert exit_code_for(text) == 0, text
# ...while real classical DSA still is.
for text in ("key = DSA.generate(2048)\n", "-----BEGIN DSA PRIVATE KEY-----\n"):
    findings = scan_text(text)
    assert [f["algorithm"] for f in findings] == ["DSA"], (text, findings)

# 3. AES-128 is INFO only, and never fails the run.
findings = scan_text('cipher = "aes-128-gcm"\n')
assert len(findings) == 1 and findings[0]["severity"] == "INFO", findings
assert exit_code_for('cipher = "aes-128-gcm"\n') == 0

# 4. MD5 / SHA-1 are BROKEN (classical), not quantum severities — and still fail.
for text in ("digest = hashes.MD5()\n", 'algo = "SHA-1"\n'):
    findings = scan_text(text)
    assert len(findings) == 1, findings
    assert findings[0]["severity"] == "BROKEN (classical)", findings
    assert exit_code_for(text) == 1

print("all tests passed")
