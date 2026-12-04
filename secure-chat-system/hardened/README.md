# Hardened build (Phase D)

Hardened version of the Phase A chat. Changes from the baseline:

| Area | Baseline | Hardened |
|---|---|---|
| Key exchange | Plain DH, 1024-bit | DH Group 14 (2048-bit) with subgroup check, **RSA-PSS signed** by the server |
| Key derivation | SHA-256(secret) | HKDF-SHA256 (salt + context) |
| Encryption | AES-256-CBC, no MAC | AES-256-GCM (nonce + tag + ciphertext) |
| Passwords | Salted SHA-256 | PBKDF2-HMAC-SHA256, 600,000 iterations, constant-time compare |

## Run
```
pip install -r requirements.txt
python server.py      # first start creates server_private.pem and server_public.pem
python client.py      # needs server_public.pem in the same folder
```
Never share or commit `server_private.pem`.

## Offline-cracking test (lab only)
`prepare_hashcat.py` converts the `test` account in `users.txt` to a Hashcat mode 10900 line
(`hashcat_input.txt`). `phaseD_wordlist.txt` is a tiny demo wordlist.

See `DESIGN_RATIONALE.md` (written for the baseline) and the full report in `../report/`.
