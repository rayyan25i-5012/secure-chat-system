
"""
Hardened Phase D chat client.

Verifies the server's RSA-PSS signature on the DH handshake,
then uses HKDF and AES-GCM for the session.
"""

import base64
import getpass
import json
import os
import socket
from pathlib import Path

try:
    from Cryptodome.Hash import SHA256
except ImportError:  # pycryptodome installs the package as 'Crypto'
    from Crypto.Hash import SHA256
try:
    from Cryptodome.PublicKey import RSA
except ImportError:  # pycryptodome installs the package as 'Crypto'
    from Crypto.PublicKey import RSA
try:
    from Cryptodome.Signature import pss
except ImportError:  # pycryptodome installs the package as 'Crypto'
    from Crypto.Signature import pss

import crypto_utils as cu


SERVER_HOST = os.environ.get("CHAT_SERVER", "localhost")
SERVER_PORT = 8080

BASE_DIR = Path(__file__).resolve().parent
SERVER_PUBLIC_KEY_FILE = BASE_DIR / "server_public.pem"


def create_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((SERVER_HOST, SERVER_PORT))
    return sock


def make_handshake_transcript(client_pub_bytes, server_pub_bytes, salt):
    """Must match the exact transcript constructed by server.py."""
    return (
        b"PhaseD-SecureChat-HandShake-v1"
        + client_pub_bytes
        + server_pub_bytes
        + salt
    )


def key_exchange(sock, reader):
    """
    Send client's DH public value.
    Receive server DH public value, salt and RSA-PSS signature.
    Verify signature before deriving the session key.
    """
    if not SERVER_PUBLIC_KEY_FILE.exists():
        raise FileNotFoundError(
            "server_public.pem is missing. Start the server once "
            "to generate its key pair, then copy its public key here."
        )

    trusted_server_key = RSA.import_key(
        SERVER_PUBLIC_KEY_FILE.read_bytes()
    )

    private, public = cu.dh_generate_keypair()

    length = (cu.DH_P.bit_length() + 7) // 8
    client_pub_bytes = public.to_bytes(length, "big")

    cu.send_msg(sock, client_pub_bytes)

    raw_handshake = cu.recv_msg(reader)
    if raw_handshake is None:
        raise ConnectionError("Server closed during key exchange.")

    try:
        handshake = json.loads(raw_handshake.decode("utf-8"))

        server_pub_bytes = bytes.fromhex(handshake["server_public"])
        salt = bytes.fromhex(handshake["salt"])
        signature = base64.b64decode(
            handshake["signature"],
            validate=True,
        )

    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError("Invalid server handshake") from exc

    if len(server_pub_bytes) != length:
        raise ValueError("Invalid server DH public value")

    if len(salt) != 32:
        raise ValueError("Invalid handshake salt")

    server_public = int.from_bytes(server_pub_bytes, "big")

    # Build exactly the same transcript the server signed.
    transcript = make_handshake_transcript(
        client_pub_bytes,
        server_pub_bytes,
        salt,
    )

    # Verify the signature using the trusted server public key.
    try:
        pss.new(trusted_server_key).verify(
            SHA256.new(transcript),
            signature,
        )
    except (ValueError, TypeError) as exc:
        raise ValueError(
            "Server authentication failed: invalid RSA signature"
        ) from exc

    # Only trust and use the server's DH value after signature verification.
    shared = cu.dh_compute_shared(private, server_public)

    key = cu.derive_aes_key(
        shared,
        salt,
        context=b"phaseD-secure-chat-v1",
    )

    return key


def request(sock, reader, key, action, username, password):
    body = {
        "action": action,
        "username": username,
        "password": password,
    }

    cu.send_secure(
        sock,
        key,
        json.dumps(body).encode("utf-8"),
    )

    raw = cu.recv_secure(reader, key)

    if raw is None:
        raise ConnectionError("Server closed the connection.")

    return json.loads(raw.decode("utf-8"))


def authenticate(sock, reader, key):
    """Register or log in until login succeeds."""
    while True:
        choice = input(
            "[1] Register  [2] Login  [3] Quit > "
        ).strip()

        if choice == "3":
            return None

        if choice not in ("1", "2"):
            continue

        username = input("Username: ").strip()
        password = getpass.getpass("Password: ")

        action = "register" if choice == "1" else "login"

        reply = request(
            sock,
            reader,
            key,
            action,
            username,
            password,
        )

        print(reply.get("msg", "No response message"))

        if reply.get("ok") and action == "login":
            return username


def main():
    print("\n\t>>>>>>>>>> Hardened Secure Chat Client <<<<<<<<<<\n")

    sock = create_socket()
    reader = sock.makefile("rb")

    try:
        key = key_exchange(sock, reader)

        print(
            "Server authenticated. "
            "Secure AES-GCM channel established."
        )

        username = authenticate(sock, reader, key)

        if username is None:
            return

        while True:
            message = input("You (Client): ")

            cu.send_secure(
                sock,
                key,
                message.encode("utf-8"),
            )

            if message == "bye":
                print("You disconnected from the chat.")
                break

            reply = cu.recv_secure(reader, key)

            if reply is None:
                print("Server closed the connection.")
                break

            print(reply.decode("utf-8"))

    except (
        ConnectionError,
        ValueError,
        OSError,
        UnicodeDecodeError,
    ) as exc:
        print("Connection error:", exc)

    finally:
        reader.close()
        sock.close()


if __name__ == "__main__":
    main()
