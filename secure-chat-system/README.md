# Secure Chat System

An encrypted client-server chat in Python that we **built, attacked and hardened** for the
CY2004 Cyber Security course (FAST School of Computing, NUCES Islamabad, Fall 2026).

> Educational project. All attack and password-cracking experiments were run in an isolated
> lab against our own application. The hardened build is not production-ready.

## The four phases

| Phase | What we did |
|---|---|
| **A. Implementation** | Chat with registration, login and encrypted messages: Diffie-Hellman key exchange, AES-256-CBC, salted SHA-256 password storage. Deliberately a *baseline* with known weak spots. |
| **B. Threat assessment** | Nmap attack-surface scans, Bandit scan, seven findings classified with CWE / OWASP and scored with CVSS v3.1, CIA impact, threat-actor profiles. |
| **C. Malware study** | Documentation-only study of the LummaC2 infostealer (CISA / FBI / MITRE ATT&CK S1213 sources): Kill Chain, ATT&CK mapping, IoCs. |
| **D. Attack and hardening** | Kali lab: cracked the baseline password hash with Hashcat, captured traffic with tcpdump / Wireshark, then built and tested a hardened version. |

## Repository layout

```
baseline/    Phase A build (+ 13 automated tests)
hardened/    Phase D build (authenticated key exchange, HKDF, AES-GCM, PBKDF2)
evidence/    Wireshark / tcpdump captures (baseline and hardened)
report/      Full project report (PDF)
```

## Baseline weaknesses and the hardened fix

| # | Baseline weakness | Hardened build |
|---|---|---|
| 1 | Unauthenticated Diffie-Hellman (man-in-the-middle possible) | DH public values signed with RSA-PSS and verified by the client |
| 2 | 1024-bit DH group (RFC 2409 Group 2) | 2048-bit RFC 3526 Group 14, with subgroup check |
| 3 | Weak KDF (single unsalted SHA-256) | HKDF-SHA256 with salt and context |
| 4 | AES-CBC with no integrity protection | AES-256-GCM (authentication tag on every message) |
| 5 | Fast password hash (salted SHA-256) | PBKDF2-HMAC-SHA256, 600,000 iterations |
| 6 | Plain credential file | Still a plain file; see limitations |

## Quick start

```
pip install -r requirements.txt     # PyCryptodome

# Terminal 1
python server.py
# Terminal 2
python client.py                    # 1 = Register, 2 = Login, type "bye" to quit
```

Run these from inside `baseline/` or `hardened/`. For the baseline you can also run
`python test_phase_a.py` (13 checks). Stop the server first, because the tests start their own.

### Hardened build: server key

On first start, `hardened/server.py` creates `server_private.pem` and `server_public.pem`.
The client trusts the server only if `server_public.pem` is next to it. **Never commit or share
`server_private.pem`** (it is in `.gitignore`).

## What we found

- The baseline's password hash was recovered with Hashcat (mode 1420) from a weak test password.
- Baseline traffic in Wireshark shows only the two DH public values in readable form; the rest is ciphertext.
- Hardened build: authenticated key exchange, registration / login and two-way messages work; `PBKDF2_ITERATIONS = 600000`.

## Limitations (what we did not show)

- We did not run a full ARP-spoofing MITM attack against the hardened build, so we do not claim it was blocked in a reproduced attack.
- We did not show a PBKDF2 cracking result; 600,000 iterations make guessing slower but weak passwords stay weak.
- `users.txt` is still a plain file, there is no login rate limit, and the chat reply comes from a single server console.
- Even strong encryption cannot protect a compromised endpoint (see the Phase C malware study).

## Team

Muhammad Rayyan Javed, Muhammad Ahmed Saeed, Harmain Hameed, Muhammad Ahmed, Muhammad Hamza Muzaffar.

## Generative AI note

Claude (Anthropic) was used to help draft parts of the code and documentation, as acknowledged in
the report. The team ran, tested and reviewed the system.
