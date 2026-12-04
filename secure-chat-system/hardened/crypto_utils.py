
"""
crypto_utils.py - hardened shared cryptographic helpers for Phase D.

Uses:
- 2048-bit Diffie-Hellman group
- HKDF-SHA256 for session key derivation
- RSA-PSS signatures for authenticating DH public values
- AES-256-GCM for encryption and message integrity
- PBKDF2-HMAC-SHA256 for password hashing
"""

import base64
import hashlib
import secrets

try:
    from Cryptodome.Cipher import AES
except ImportError:  # pycryptodome installs the package as 'Crypto'
    from Crypto.Cipher import AES
try:
    from Cryptodome.Hash import SHA256
except ImportError:  # pycryptodome installs the package as 'Crypto'
    from Crypto.Hash import SHA256
try:
    from Cryptodome.Protocol.KDF import HKDF
except ImportError:  # pycryptodome installs the package as 'Crypto'
    from Crypto.Protocol.KDF import HKDF
try:
    from Cryptodome.PublicKey import RSA
except ImportError:  # pycryptodome installs the package as 'Crypto'
    from Crypto.PublicKey import RSA
try:
    from Cryptodome.Signature import pss
except ImportError:  # pycryptodome installs the package as 'Crypto'
    from Crypto.Signature import pss


# --------------------------------------------------------------------------
# Diffie-Hellman parameters: RFC 3526, Group 14 (2048-bit MODP)
# --------------------------------------------------------------------------

DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552B"
    "B9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF",
    16,
)

DH_G = 2
DH_PRIVATE_BITS = 256


def dh_generate_keypair():
    """Return (private, public) for Diffie-Hellman."""
    private = secrets.randbits(DH_PRIVATE_BITS)
    private = max(private, 2)
    public = pow(DH_G, private, DH_P)
    return private, public


def dh_compute_shared(private, peer_public):
    """Calculate the DH shared secret and reject invalid public values."""
    if not isinstance(peer_public, int):
        raise ValueError("DH public value must be an integer")

    if not (2 <= peer_public <= DH_P - 2):
        raise ValueError("invalid DH public value")

    # Require the public value to be in the large prime-order subgroup.
    q = (DH_P - 1) // 2
    if pow(peer_public, q, DH_P) != 1:
        raise ValueError("DH public value is not in the expected subgroup")

    return pow(peer_public, private, DH_P)


# --------------------------------------------------------------------------
# Session key derivation
# --------------------------------------------------------------------------

def derive_aes_key(shared_secret, salt, context=b"phaseD-secure-chat"):
    """
    Derive a 256-bit AES key from the DH shared secret using HKDF-SHA256.

    Both client and server must use the same salt and context.
    """
    if not isinstance(salt, bytes) or len(salt) < 16:
        raise ValueError("HKDF salt must be at least 16 bytes")

    length = (DH_P.bit_length() + 7) // 8
    secret_bytes = shared_secret.to_bytes(length, "big")

    return HKDF(
        secret_bytes,
        32,
        salt,
        SHA256,
        context=context,
    )


# --------------------------------------------------------------------------
# RSA-PSS signatures for authenticating DH public values
# --------------------------------------------------------------------------

def generate_rsa_keypair(bits=2048):
    """Return (private_key_pem, public_key_pem)."""
    key = RSA.generate(bits)
    private_pem = key.export_key()
    public_pem = key.public_key().export_key()
    return private_pem, public_pem


def sign_dh_public(private_key_pem, dh_public):
    """Sign a DH public value using an RSA private key in PEM format."""
    private_key = RSA.import_key(private_key_pem)

    length = (DH_P.bit_length() + 7) // 8
    message = dh_public.to_bytes(length, "big")

    digest = SHA256.new(message)
    signature = pss.new(private_key).sign(digest)
    return signature


def verify_dh_public(public_key_pem, dh_public, signature):
    """Return True if the RSA-PSS signature on the DH value is valid."""
    try:
        public_key = RSA.import_key(public_key_pem)

        length = (DH_P.bit_length() + 7) // 8
        message = dh_public.to_bytes(length, "big")

        digest = SHA256.new(message)
        pss.new(public_key).verify(digest, signature)
        return True
    except (ValueError, TypeError, IndexError):
        return False


# --------------------------------------------------------------------------
# AES-256-GCM authenticated encryption
# --------------------------------------------------------------------------

GCM_NONCE_BYTES = 12
GCM_TAG_BYTES = 16


def encrypt(key, plaintext):
    """
    Encrypt using AES-GCM.
    Returns nonce || tag || ciphertext.
    """
    if len(key) != 32:
        raise ValueError("AES key must be 32 bytes")

    nonce = secrets.token_bytes(GCM_NONCE_BYTES)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=GCM_TAG_BYTES)

    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return nonce + tag + ciphertext


def decrypt(key, blob):
    """
    Decrypt AES-GCM data and verify integrity.
    Raises ValueError if the message was modified or malformed.
    """
    minimum_length = GCM_NONCE_BYTES + GCM_TAG_BYTES

    if len(blob) < minimum_length:
        raise ValueError("malformed ciphertext")

    nonce = blob[:GCM_NONCE_BYTES]
    tag = blob[GCM_NONCE_BYTES:minimum_length]
    ciphertext = blob[minimum_length:]

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=GCM_TAG_BYTES)

    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise ValueError("message authentication failed") from exc


# --------------------------------------------------------------------------
# Password hashing: PBKDF2-HMAC-SHA256
# --------------------------------------------------------------------------

SALT_BYTES = 16
PASSWORD_HASH_BYTES = 32
PBKDF2_ITERATIONS = 600_000


def hash_password(password, salt=None):
    """
    Return (salt, digest) as bytes.

    Store salt and digest in users.txt.
    """
    if salt is None:
        salt = secrets.token_bytes(SALT_BYTES)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=PASSWORD_HASH_BYTES,
    )

    return salt, digest


def verify_password(password, salt, expected_digest):
    """Return True if password matches the stored PBKDF2 digest."""
    _, digest = hash_password(password, salt)
    return secrets.compare_digest(digest, expected_digest)


# --------------------------------------------------------------------------
# Message framing: base64 + newline
# --------------------------------------------------------------------------

MAX_MESSAGE_BYTES = 1_000_000


def send_msg(sock, data):
    if len(data) > MAX_MESSAGE_BYTES:
        raise ValueError("message too large")

    sock.sendall(base64.b64encode(data) + b"\n")


def recv_msg(reader):
    line = reader.readline(MAX_MESSAGE_BYTES + 2)

    if not line:
        return None

    if len(line) > MAX_MESSAGE_BYTES + 1 or not line.endswith(b"\n"):
        raise ValueError("message frame too large or incomplete")

    try:
        return base64.b64decode(line.strip(), validate=True)
    except Exception as exc:
        raise ValueError("invalid base64 message frame") from exc


def send_secure(sock, key, plaintext):
    send_msg(sock, encrypt(key, plaintext))


def recv_secure(reader, key):
    """Receive and decrypt one message; return None on peer disconnect."""
    blob = recv_msg(reader)

    if blob is None:
        return None

    return decrypt(key, blob)
