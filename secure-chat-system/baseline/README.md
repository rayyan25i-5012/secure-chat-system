# Secure Chat System - Phase A (Baseline Build)

CY2004 Cyber Security semester project. Client-server chat with Diffie-Hellman
key exchange, AES-256 encryption, and salted password storage.

## Files
| File | Purpose |
|---|---|
| `server.py` | Chat server: DH handshake, register/login, encrypted chat |
| `client.py` | Chat client: DH handshake, register/login menu, encrypted chat |
| `crypto_utils.py` | Shared crypto: DH, key derivation, AES-CBC, password hash, framing |
| `test_phase_a.py` | Automated functional + wire-inspection tests (13 checks) |
| `users.txt` | Created at runtime: `username:salt_hex:hash_hex` |

## Setup
```
pip install -r requirements.txt      # PyCryptodome
```

## Run
Terminal 1 (server - you type the server's replies here):
```
python3 server.py
```
Terminal 2 (client):
```
python3 client.py
```
For the multi-VM lab, point the client at the server:
`CHAT_SERVER=192.168.56.10 python3 client.py`

Client flow: `1` Register -> `2` Login -> chat. Type `bye` to quit.

## Test
```
python3 test_phase_a.py
```

## Protocol
1. Client sends DH public value (base64, newline-framed); server replies with its own.
2. Both derive `K = SHA-256(shared_secret)` (AES-256 key).
3. Every later message is `base64( IV(16) || AES-256-CBC(PKCS7(plaintext)) )`.
4. Register/login are JSON objects, encrypted: `{"action","username","password"}`.
5. Chat messages are encrypted text; `bye` ends the session.

## Known baseline weaknesses (intentional - analysed in Phase B, attacked and fixed in Phase D)
1. Unauthenticated DH -> man-in-the-middle possible
2. Fast salted SHA-256 for passwords -> cheap offline cracking
3. AES-CBC with no MAC/AEAD -> no integrity protection
4. Weak KDF (single unsalted SHA-256 of the secret)
5. Unprotected `users.txt` (plain file, default permissions)
6. 1024-bit DH group (RFC 2409 Group 2) is below today's recommended size

## Generative-AI acknowledgement
This code was drafted with the help of generative AI (Claude). The team must
review, modify and fully understand every line before submission, and keep this
note in the submission as required by the project brief (Section 10).
