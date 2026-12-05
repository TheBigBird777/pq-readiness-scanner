# pq-readiness-scanner

Find quantum-vulnerable cryptography in your codebase before a quantum
computer finds it for you.

`pq_scan.py` walks a project and flags algorithms that Shor's algorithm
breaks outright (RSA, ECDSA/ECDH, Ed25519/X25519, Diffie-Hellman, DSA),
plus legacy TLS settings. Every finding names its NIST post-quantum
replacement. Per NIST IR 8547, these algorithms are deprecated after 2030
and disallowed after 2035.

| Vulnerable | Replacement (NIST standard) |
|---|---|
| RSA, ECDH, DH key exchange | ML-KEM-768 (FIPS 203) |
| RSA/ECDSA/DSA signatures | ML-DSA-65 (FIPS 204) |
| Hash-based signature need | SLH-DSA (FIPS 205) |
| TLS ≤ 1.1 | TLS 1.3 with hybrid X25519MLKEM768 |

**Classically broken (not quantum findings):** MD5 and SHA-1 are reported
under their own "BROKEN (classical)" label — they were broken by ordinary
computers, not quantum ones. Replace with SHA-384 or SHA3-256. SHA-1 is
deprecated now and disallowed in FIPS-validated modules after 2030
(NIST IR 8547 Table 8).

**Informational only:** AES-128 is *not* a quantum vulnerability. NIST
IR 8547 Table 6 puts AES-128 in Category 1, and NIST does not expect to
transition away from it; the scanner reports it as INFO, never counts it
as a vulnerability, and it never affects the exit code. Only CNSA 2.0
(US national security systems) requires AES-256.

Why now: **harvest now, decrypt later.** Anything encrypted with RSA or ECC
today can be recorded and decrypted once a cryptographically relevant
quantum computer exists. On 2 December 2026 the NSA advised National
Security Systems owners, operators and vendors to "immediately accelerate
the transition" to post-quantum cryptography
([NSA](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)),
and a same-day joint statement from ONCD, NSA and CISA urged industry and
government to "expeditiously upgrade" digital infrastructure
([joint statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)).
And by Mosca's inequality: if your data must stay secret X years and
migration takes Y years, you're already late when X + Y exceeds the years
until a cryptographically relevant quantum computer.

## Use

```bash
python3 pq_scan.py /path/to/project          # human-readable report
python3 pq_scan.py /path/to/project --json   # machine-readable
python3 pq_scan.py examples/                 # try it on the demo file
```

Stdlib only, no dependencies. Exit code is 1 when any CRITICAL, HIGH, or
BROKEN (classical) finding exists, so it can gate a CI pipeline. INFO
findings (AES-128) never affect the exit code.

## Honest limits

This is a pattern scanner, not a proof. It will miss crypto hidden behind
libraries, generated code, or config it doesn't recognise, and it can flag
mentions in comments. Treat a clean run as "nothing obvious," then review
by hand. It reads code — it never sends anything anywhere.

## License

MIT

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound
