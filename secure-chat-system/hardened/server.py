
"""
Hardened Phase D chat server.

Uses:
- RSA-PSS authenticated DH handshake
- HKDF session key derivation
- AES-GCM protected chat messages
- PBKDF2 password verification
"""

import base64
import hashlib
import json
import os
import socket
import threading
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


BASE_DIR = Path(__file__).resolve().parent
USERS_FILE = BASE_DIR / "users.txt"
PRIVATE_KEY_FILE = BASE_DIR / "server_private.pem"
PUBLIC_KEY_FILE = BASE_DIR / "server_public.pem"

file_lock = threading.Lock()
console_lock = threading.Lock()


# ---------------------------- server RSA key ----------------------------

def load_or_create_server_key():
    """
    Create a persistent RSA key pair if one does not already exist.

    Keep server_private.pem on the server only.
    Copy server_public.pem to the client as its trusted server key.
    """
    if PRIVATE_KEY_FILE.exists() and PUBLIC_KEY_FILE.exists():
        private_key = RSA.import_key(PRIVATE_KEY_FILE.read_bytes())
        public_key = RSA.import_key(PUBLIC_KEY_FILE.read_bytes())
        return private_key, public_key

    private_key = RSA.generate(2048)
    public_key = private_key.public_key()

    PRIVATE_KEY_FILE.write_bytes(private_key.export_key())
    PUBLIC_KEY_FILE.write_bytes(public_key.export_key())

    try:
        os.chmod(PRIVATE_KEY_FILE, 0o600)
    except OSError:
        pass

    print("Created server RSA key pair.")
    print("Copy server_public.pem to the client as its trusted key.")
    print("Do NOT share server_private.pem.")

    return private_key, public_key


SERVER_PRIVATE_KEY, SERVER_PUBLIC_KEY = load_or_create_server_key()


# ---------------------------- credential store --------------------------

def load_users():
    users = {}

    try:
        with open(USERS_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue

                parts = line.split(":")
                if len(parts) != 3:
                    continue

                name, salt_hex, digest_hex = parts
                users[name] = (
                    bytes.fromhex(salt_hex),
                    bytes.fromhex(digest_hex),
                )

    except FileNotFoundError:
        pass

    return users


def register_user(username, password):
    if (
        not username
        or ":" in username
        or "\n" in username
        or not password
    ):
        return False, "Invalid username or password"

    with file_lock:
        if username in load_users():
            return False, "Username already exists"

        salt, digest = cu.hash_password(password)

        with open(USERS_FILE, "a", encoding="utf-8") as f:
            f.write(
                f"{username}:{salt.hex()}:{digest.hex()}\n"
            )

    return True, "Registration successful"


def verify_user(username, password):
    with file_lock:
        users = load_users()

    if username not in users:
        return False

    salt, stored_digest = users[username]

    return cu.verify_password(
        password,
        salt,
        stored_digest,
    )


# ---------------------------- encrypted messages ------------------------

def send_json(sock, key, obj):
    data = json.dumps(obj).encode("utf-8")
    cu.send_secure(sock, key, data)


# ---------------------------- authenticated DH --------------------------

def make_handshake_transcript(client_pub_bytes, server_pub_bytes, salt):
    """
    Bind both DH public values and the HKDF salt into the RSA signature.
    This prevents an attacker from replacing either DH value.
    """
    return (
        b"PhaseD-SecureChat-HandShake-v1"
        + client_pub_bytes
        + server_pub_bytes
        + salt
    )


def key_exchange(client_socket, reader):
    """
    Receive the client's DH public value, create the server's DH value,
    sign the complete handshake transcript, and derive the session key.
    """
    length = (cu.DH_P.bit_length() + 7) // 8

    client_pub_bytes = cu.recv_msg(reader)

    if client_pub_bytes is None or len(client_pub_bytes) != length:
        raise ValueError("invalid client DH public value")

    client_pub = int.from_bytes(client_pub_bytes, "big")

    # Validate the client's public value and calculate the shared secret.
    private, server_pub = cu.dh_generate_keypair()
    shared = cu.dh_compute_shared(private, client_pub)

    server_pub_bytes = server_pub.to_bytes(length, "big")
    salt = os.urandom(32)

    transcript = make_handshake_transcript(
        client_pub_bytes,
        server_pub_bytes,
        salt,
    )

    digest = SHA256.new(transcript)
    signature = pss.new(SERVER_PRIVATE_KEY).sign(digest)

    # Send server DH value, salt, and signature in a plaintext handshake.
    handshake = {
        "server_public": server_pub_bytes.hex(),
        "salt": salt.hex(),
        "signature": base64.b64encode(signature).decode("ascii"),
    }

    cu.send_msg(
        client_socket,
        json.dumps(handshake).encode("utf-8"),
    )

    key = cu.derive_aes_key(
        shared,
        salt,
        context=b"phaseD-secure-chat-v1",
    )

    return key


# ---------------------------- authentication ----------------------------

def authenticate(client_socket, reader, key):
    while True:
        raw = cu.recv_secure(reader, key)

        if raw is None:
            return None

        try:
            request = json.loads(raw.decode("utf-8"))

            action = request.get("action")
            username = request.get("username", "")
            password = request.get("password", "")

            if not isinstance(username, str) or not isinstance(password, str):
                raise ValueError("Invalid field types")

        except (ValueError, AttributeError, TypeError):
            send_json(
                client_socket,
                key,
                {"ok": False, "msg": "Bad request"},
            )
            continue

        if action == "register":
            ok, message = register_user(username, password)

        elif action == "login":
            ok = verify_user(username, password)
            message = (
                "Login successful"
                if ok
                else "Invalid username or password"
            )

        else:
            ok, message = False, "Unknown action"

        send_json(
            client_socket,
            key,
            {"ok": ok, "msg": message},
        )

        if ok and action == "login":
            return username


# ---------------------------- client session ----------------------------

def handle_client(client_socket, client_address):
    reader = client_socket.makefile("rb")

    try:
        key = key_exchange(client_socket, reader)
        print(f"[{client_address}] authenticated key exchange complete")

        username = authenticate(client_socket, reader, key)

        if username is None:
            print(f"Client {client_address} disconnected before login.")
            return

        print(f"[{client_address}] logged in as '{username}'")

        while True:
            data = cu.recv_secure(reader, key)

            if data is None:
                print(f"Client {client_address} disconnected.")
                break

            message = data.decode("utf-8")

            if message == "bye":
                print(f"Client {username} left the chat.")
                break

            with console_lock:
                print(f"{username}: {message}")
                response = input("You (Server): ")

            outgoing = ("Server: " + response).encode("utf-8")
            cu.send_secure(client_socket, key, outgoing)

    except (ValueError, OSError, UnicodeDecodeError) as exc:
        print(f"Session with {client_address} ended: {exc}")

    finally:
        reader.close()
        client_socket.close()


# ---------------------------- server main -------------------------------

def main():
    print("\n\t>>>>>>>>>> Hardened Secure Chat Server <<<<<<<<<<\n")

    server_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    )

    server_socket.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1,
    )

    server_socket.bind(("", 8080))
    server_socket.listen(5)

    print("Server listening on port 8080. Waiting for connections...\n")

    try:
        while True:
            client_socket, client_address = server_socket.accept()
            print("Connected:", client_address)

            thread = threading.Thread(
                target=handle_client,
                args=(client_socket, client_address),
                daemon=True,
            )

            thread.start()

    except KeyboardInterrupt:
        print("\nServer shutting down.")

    finally:
        server_socket.close()


if __name__ == "__main__":
    main()
