import getpass
import json
import os
import socket

import crypto_utils as cu

SERVER_HOST = os.environ.get("CHAT_SERVER", "localhost")
SERVER_PORT = 8080


def create_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((SERVER_HOST, SERVER_PORT))
    return sock


def key_exchange(sock, reader):
    """Diffie-Hellman: send our public value, receive the server's, derive AES key K_ab."""
    priv, pub = cu.dh_generate_keypair()
    length = (cu.DH_P.bit_length() + 7) // 8
    cu.send_msg(sock, pub.to_bytes(length, "big"))
    server_pub = int.from_bytes(cu.recv_msg(reader), "big")
    shared = cu.dh_compute_shared(priv, server_pub)
    return cu.derive_aes_key(shared)


def request(sock, reader, key, action, username, password):
    """Send an encrypted register/login request and return the server's reply dict."""
    body = {"action": action, "username": username, "password": password}
    cu.send_secure(sock, key, json.dumps(body).encode("utf-8"))
    raw = cu.recv_secure(reader, key)
    if raw is None:
        raise ConnectionError("Server closed the connection.")
    return json.loads(raw.decode("utf-8"))


def authenticate(sock, reader, key):
    """Menu loop: register / login until login succeeds. Returns the username."""
    while True:
        choice = input("[1] Register  [2] Login  [3] Quit > ").strip()
        if choice == "3":
            return None
        if choice not in ("1", "2"):
            continue
        username = input("Username = ").strip()
        password = getpass.getpass("Password = ")
        action = "register" if choice == "1" else "login"
        reply = request(sock, reader, key, action, username, password)
        print(reply["msg"])
        if reply["ok"] and action == "login":
            return username


def main():
    print("\n\t--------- XYZ University Chat Client ---------\n\n")
    sock = create_socket()
    reader = sock.makefile('rb')

    try:
        key = key_exchange(sock, reader)
        print("Secure channel established (Diffie-Hellman + AES-256)")

        if authenticate(sock, reader, key) is None:
            return

        while True:
            message = input("You (Client) = ")
            cu.send_secure(sock, key, message.encode('utf-8'))

            if message == "bye":
                print("You disconnected from the chat :/")
                break

            reply = cu.recv_secure(reader, key)
            if reply is None:
                print("Server closed the connection!")
                break
            print(reply.decode('utf-8'))
    except (ConnectionError, ValueError, OSError) as e:
        print("Connection error = ", e)
    finally:
        reader.close()
        sock.close()


if __name__ == "__main__":
    main()
