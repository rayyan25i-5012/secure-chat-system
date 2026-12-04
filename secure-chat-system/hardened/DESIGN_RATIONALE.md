# Phase A - Design Rationale

Goal: a working baseline that satisfies the Phase A requirements (DH key
exchange, AES for all credential and message traffic, salted hashed credentials
in a file) and is a realistic target for Phases B (analysis) and D (attack and
hardening). Where a choice is deliberately weaker than best practice, it is
flagged **[baseline weakness]** and the Phase D fix is named.

## 1. Key exchange: finite-field Diffie-Hellman
| Decision | Choice | Why |
|---|---|---|
| Group | RFC 2409 Oakley Group 2: 1024-bit MODP safe prime, g = 2 | A standardised, published group, so we do not invent our own prime (a bad prime breaks DH). The prime is a *safe prime* (p and (p-1)/2 both prime - verified in code), which avoids small-subgroup attacks. 1024 bits runs instantly in a lab and is a realistic "legacy" setting. |
| Private exponent | 256 random bits from `secrets` (top bit set) | Exponent length of ~2x the target security level is standard; CSPRNG, not `random`. |
| Peer value check | reject 1, p-1 and out-of-range | Prevents trivial shared-secret values (1 or -1 mod p). |
| Authentication | **none** | **[baseline weakness]** Nobody proves who sent the public value, so an active attacker can run DH with each side (MITM, CWE-300). Phase D fix: sign DH values with RSA / PKI. |
| Group size | 1024 bit | **[baseline weakness]** Within reach of nation-state attackers (Logjam). Phase D fix: RFC 3526 2048-bit+ group. |

## 2. Key derivation
`K = SHA-256(shared_secret as big-endian bytes)` -> 256-bit AES key.

Why: DH output is a big integer with non-uniform structure and must be hashed
before use as a symmetric key. SHA-256 gives exactly 32 bytes for AES-256 and is
simple to explain. **[baseline weakness]** No salt, no context/label, one fast
hash, and the same key is used for both directions. Phase D fix: HKDF (or
PBKDF2) with salt and separate keys per direction / purpose.

## 3. Confidentiality: AES-256-CBC
| Decision | Choice | Why |
|---|---|---|
| Cipher | AES | Required; the standard, hardware-accelerated block cipher. |
| Key size | 256 bits | Largest standard size; costs nothing extra and exceeds the strength of the 1024-bit DH feeding it. |
| Mode | CBC with PKCS#7 padding | Standard confidentiality mode, covered in the course. ECB is rejected: it leaks patterns (identical plaintext blocks -> identical ciphertext). |
| IV | 16 random bytes per message, sent in clear before the ciphertext | CBC needs an unpredictable, never-repeating IV; a fresh random IV per message means identical messages encrypt differently. |
| Integrity | **none** | **[baseline weakness]** CBC is malleable (bit-flipping) and padding errors can act as an oracle; the receiver cannot detect modification. Phase D fix: AES-GCM or encrypt-then-HMAC. |
| Scope | Everything after the handshake - register/login credentials *and* chat | Required: "AES for all credential and message traffic." Only the DH public values travel unencrypted (they are public by design). |

## 4. Password storage
| Decision | Choice | Why |
|---|---|---|
| Hash | SHA-256 over `salt \|\| password` | Satisfies "salted hashing" and is easy to crack offline with Hashcat, giving Phase D a measurable before/after. **[baseline weakness]** SHA-256 is fast (billions of guesses per second on a GPU). Phase D fix: bcrypt / Argon2 / PBKDF2 with a work factor. |
| Salt | 16 random bytes per user (`secrets`) | Unique salt means identical passwords give different hashes and defeats precomputed rainbow tables. 128 bits makes collisions negligible. |
| Verification | recompute with stored salt and compare | Server never stores or logs the plaintext password. |
| Storage | `users.txt`, one line `username:salt_hex:hash_hex` | Required: "store credentials in a file". Hex keeps it a readable text format for demos and cracking. **[baseline weakness]** File is unencrypted, default permissions, no integrity protection (anyone with read access gets every hash; with write access can replace one). Phase D: restrict permissions, protect the file. |
| Concurrency | `threading.Lock` around file access | Two clients registering simultaneously must not corrupt the file. |

## 5. Protocol and implementation choices
- **Framing:** kept from the starter code (base64 + newline = one message) - TCP is a stream with no message boundaries, and raw ciphertext is not valid UTF-8.
- **Register/login as JSON:** unambiguous parsing regardless of what characters appear in a password.
- **Threads per client:** from the starter code; the server operator replies on the console, guarded by a lock so two sessions do not interleave prompts.
- **Usernames** may not contain `:` (the file delimiter) - input validation to prevent file-format injection.
- **Fresh DH keypair per connection** gives a different session key every time (tested).

## 6. Trade-offs (security vs usability vs performance)
- 1024-bit DH and a fast hash keep the demo instant but are exactly what the brief expects Phase B to flag; the report shows measured before/after in Phase D.
- Plain `users.txt` is easy to inspect and attack in the lab, at the cost of real-world security.
- CBC without a MAC is simpler to implement and explain, at the cost of integrity.

## 7. Mapping to Phase B findings (for the viva)
| Phase B finding | Where it lives in the code |
|---|---|
| Unauthenticated key exchange (MITM) | `key_exchange()` in `client.py` and `server.py` - public values sent as-is |
| Fast hash for passwords | `hash_password()` in `crypto_utils.py` |
| Encryption without integrity | `encrypt()` / `decrypt()` in `crypto_utils.py` (CBC, no MAC) |
| Weak key derivation | `derive_aes_key()` in `crypto_utils.py` |
| Unprotected credential file | `register_user()` / `USERS_FILE` in `server.py` |
