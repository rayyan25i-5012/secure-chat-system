"""
crypto_utils.py - shared cryptographic helpers for the baseline (Phase A) build.

Everything the client and server both need lives here: Diffie-Hellman,
key derivation, AES encryption/decryption, and message framing.

NOTE: this is the BASELINE build. Several choices below are deliberately
modest (see DESIGN_RATIONALE.md) because Phases B and D analyse, attack and
then harden them. Each weak spot is marked with "BASELINE:".
"""
import base64
import hashlib
import secrets

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# --------------------------------------------------------------------------
# Diffie-Hellman parameters
# --------------------------------------------------------------------------
# RFC 2409 "Second Oakley Group": a well-known 1024-bit MODP safe prime, g = 2.
# BASELINE: 1024 bits is considered too small today (Logjam, 2015). Phase D
# replaces it with a 2048-bit+ group (e.g. RFC 3526).
DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
    16,
)
DH_G = 2
DH_PRIVATE_BITS = 256        # private exponent size (>= 2x the 128-bit security level)


def dh_generate_keypair():
    """Return (private, public) where public = g^private mod p."""
    private = secrets.randbits(DH_PRIVATE_BITS) | (1 << (DH_PRIVATE_BITS - 1))
    public = pow(DH_G, private, DH_P)
    return private, public


def dh_compute_shared(private, peer_public):
    """Compute the shared secret, rejecting invalid peer values (1, p-1, out of range)."""
    if not (1 < peer_public < DH_P - 1):
        raise ValueError("invalid DH public value")
    return pow(peer_public, private, DH_P)


def derive_aes_key(shared_secret):
    """
    Turn the DH shared secret into a 256-bit AES key.
    BASELINE: a single unsalted SHA-256 of the secret. Fast, no salt, no
    context binding - a weak KDF. Phase D swaps this for HKDF/PBKDF2.
    """
    length = (DH_P.bit_length() + 7) // 8
    return hashlib.sha256(shared_secret.to_bytes(length, "big")).digest()


# --------------------------------------------------------------------------
# AES-256-CBC encryption
# --------------------------------------------------------------------------
def encrypt(key, plaintext):
    """AES-256-CBC with a fresh random IV per message. Returns IV || ciphertext.
    BASELINE: confidentiality only - no MAC / AEAD, so tampering is not detected.
    """
    iv = secrets.token_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return iv + cipher.encrypt(pad(plaintext, AES.block_size))


def decrypt(key, blob):
    """Inverse of encrypt(). Raises ValueError on malformed input."""
    if len(blob) < 32 or len(blob) % 16 != 0:
        raise ValueError("malformed ciphertext")
    iv, ct = blob[:16], blob[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), AES.block_size)


# --------------------------------------------------------------------------
# Password hashing
# --------------------------------------------------------------------------
SALT_BYTES = 16


def hash_password(password, salt=None):
    """Return (salt, digest) as bytes. Salted SHA-256: SHA256(salt || password).
    BASELINE: SHA-256 is fast, so offline cracking is cheap (Phase D attack).
    """
    if salt is None:
        salt = secrets.token_bytes(SALT_BYTES)
    digest = hashlib.sha256(salt + password.encode("utf-8")).digest()
    return salt, digest


# --------------------------------------------------------------------------
# Framing (same scheme as the starter code: base64 + newline = one message)
# --------------------------------------------------------------------------
def send_msg(sock, data):
    sock.sendall(base64.b64encode(data) + b"\n")


def recv_msg(reader):
    line = reader.readline()
    if not line:
        return None
    return base64.b64decode(line.strip())


def send_secure(sock, key, plaintext):
    send_msg(sock, encrypt(key, plaintext))


def recv_secure(reader, key):
    """Receive and decrypt one message. Returns None if the peer closed."""
    blob = recv_msg(reader)
    if blob is None:
        return None
    return decrypt(key, blob)
