import json
import socket
import threading

import crypto_utils as cu

USERS_FILE = "users.txt"          # format per line: username:salt_hex:hash_hex
# BASELINE: plain text file, default permissions, no integrity protection.
file_lock = threading.Lock()      # protects users.txt across client threads
console_lock = threading.Lock()   # only one session talks to the operator at a time


# ---------------------------- credential store --------===--------------------
def load_users():
    users = {}
    try:
        with open(USERS_FILE, "r") as f:
            for line in f:
                line = line.strip()
                if line:
                    name, salt, digest = line.split(":")
                    users[name] = (bytes.fromhex(salt), bytes.fromhex(digest))
    except FileNotFoundError:
        pass
    return users


def register_user(username, password):
    """Returns (ok, message)."""
    if not username or ":" in username or not password:
        return False, "Invalid username or password"
    with file_lock:
        if username in load_users():
            return False, "Username already exists"
        salt, digest = cu.hash_password(password)
        with open(USERS_FILE, "a") as f:
            f.write(f"{username}:{salt.hex()}:{digest.hex()}\n")
    return True, "Registration successful"


def verify_user(username, password):
    with file_lock:
        users = load_users()
    if username not in users:
        return False
    salt, stored = users[username]
    _, digest = cu.hash_password(password, salt)
    return digest == stored


# ------------------------------ client session ----------------------------
def send_json(sock, key, obj):
    cu.send_secure(sock, key, json.dumps(obj).encode("utf-8"))


def key_exchange(client_socket, reader):
    """Diffie-Hellman: receive client's public value, send ours, derive AES key."""
    client_pub = int.from_bytes(cu.recv_msg(reader), "big")
    priv, pub = cu.dh_generate_keypair()
    length = (cu.DH_P.bit_length() + 7) // 8
    cu.send_msg(client_socket, pub.to_bytes(length, "big"))
    shared = cu.dh_compute_shared(priv, client_pub)
    return cu.derive_aes_key(shared)


def authenticate(client_socket, reader, key):
    """Loop until the client logs in successfully. Returns the username or None."""
    while True:
        raw = cu.recv_secure(reader, key)
        if raw is None:
            return None
        try:
            req = json.loads(raw.decode("utf-8"))
            action = req.get("action")
            username = req.get("username", "")
            password = req.get("password", "")
        except (ValueError, AttributeError):
            send_json(client_socket, key, {"ok": False, "msg": "Bad request"})
            continue

        if action == "register":
            ok, msg = register_user(username, password)
        elif action == "login":
            ok = verify_user(username, password)
            msg = "Login successful" if ok else "Invalid username or password"
        else:
            ok, msg = False, "Unknown action"
        send_json(client_socket, key, {"ok": ok, "msg": msg})
        if ok and action == "login":
            return username


def handle_client(client_socket, client_address):
    reader = client_socket.makefile('rb')
    try:
        # 1. Diffie-Hellman key exchange -> shared AES key
        key = key_exchange(client_socket, reader)
        print(f"[{client_address}] key exchange complete")

        # 2. Registration / login (all encrypted)
        username = authenticate(client_socket, reader, key)
        if username is None:
            print(f"Client {client_address} disconnected before login.")
            return
        print(f"[{client_address}] logged in as '{username}'")

        # 3. Encrypted chat
        while True:
            data = cu.recv_secure(reader, key)
            if data is None:
                print(f"Client {client_address} disconnected.")
                break
            message = data.decode('utf-8')

            if message == "bye":
                print(f"Client {username} left the chat.")
                break

            with console_lock:
                print(f"{username}:", message)
                response = input("You (Server): ")
            out = ("Server: " + response).encode('utf-8')
            cu.send_secure(client_socket, key, out)
    except (ValueError, OSError) as e:
        print(f"Session with {client_address} ended: {e}")
    finally:
        reader.close()
        client_socket.close()


def main():
    print("\n\t>>>>>>>>>> XYZ University Chat Server <<<<<<<<<<\n\n")
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind(('', 8080))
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
