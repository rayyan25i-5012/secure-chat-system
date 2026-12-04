"""
Functional tests for the Phase A baseline.
Starts the real server, puts a logging relay between client and server (so we
can inspect exactly what is on the wire), and drives the real protocol.

Run:  python3 test_phase_a.py
"""
import json, os, socket, subprocess, sys, threading, time

import crypto_utils as cu

ROOT = os.path.dirname(os.path.abspath(__file__))
captured = bytearray()


def relay(listen_port, target_port):
    """Dumb TCP relay that records every byte (a passive eavesdropper)."""
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", listen_port)); srv.listen(5)

    def pipe(a, b):
        try:
            while True:
                d = a.recv(4096)
                if not d: break
                captured.extend(d); b.sendall(d)
        except OSError: pass
        finally:
            for s in (a, b):
                try: s.shutdown(socket.SHUT_RDWR)
                except OSError: pass

    def accept_loop():
        while True:
            c, _ = srv.accept()
            s = socket.create_connection(("127.0.0.1", target_port))
            threading.Thread(target=pipe, args=(c, s), daemon=True).start()
            threading.Thread(target=pipe, args=(s, c), daemon=True).start()
    threading.Thread(target=accept_loop, daemon=True).start()


class Session:
    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port))
        self.reader = self.sock.makefile("rb")
        priv, pub = cu.dh_generate_keypair()
        n = (cu.DH_P.bit_length() + 7) // 8
        cu.send_msg(self.sock, pub.to_bytes(n, "big"))
        spub = int.from_bytes(cu.recv_msg(self.reader), "big")
        self.key = cu.derive_aes_key(cu.dh_compute_shared(priv, spub))

    def auth(self, action, user, pw):
        cu.send_secure(self.sock, self.key, json.dumps(
            {"action": action, "username": user, "password": pw}).encode())
        return json.loads(cu.recv_secure(self.reader, self.key))

    def say(self, text):
        cu.send_secure(self.sock, self.key, text.encode())
        r = cu.recv_secure(self.reader, self.key)
        return r.decode() if r else None


results = []
def check(name, cond):
    results.append(cond); print(("PASS" if cond else "FAIL"), "-", name)


def main():
    if os.path.exists(os.path.join(ROOT, "users.txt")):
        os.remove(os.path.join(ROOT, "users.txt"))
    # server's console input() is fed automatically
    server = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT,
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, text=True)
    time.sleep(1.0)
    relay(9090, 8080)
    time.sleep(0.3)

    try:
        s = Session(9090)
        check("DH: client and server derive the same key (decryption works)",
              s.auth("register", "alice", "Secret#123")["ok"])
        check("Duplicate registration rejected",
              not s.auth("register", "alice", "other")["ok"])
        check("Login with wrong password rejected",
              not s.auth("login", "alice", "wrong")["ok"])
        check("Login with unknown user rejected",
              not s.auth("login", "bob", "x")["ok"])
        check("Login with correct password accepted",
              s.auth("login", "alice", "Secret#123")["ok"])

        server.stdin.write("Hello Alice\n"); server.stdin.flush()
        check("Encrypted chat round-trip", s.say("Top secret message") == "Server: Hello Alice")
        cu.send_secure(s.sock, s.key, b"bye"); s.sock.close()

        # second concurrent-style client must get a DIFFERENT session key
        s2 = Session(9090)
        check("Fresh DH per connection -> different session key", s2.key != s.key)
        s2.sock.close()
        time.sleep(0.3)

        wire = bytes(captured)
        check("Wire contains no plaintext password", b"Secret#123" not in wire)
        check("Wire contains no plaintext chat message", b"Top secret" not in wire)
        check("Wire contains no plaintext username", b"alice" not in wire)

        data = open(os.path.join(ROOT, "users.txt")).read()
        check("Credential file has no plaintext password", "Secret#123" not in data)
        name, salt, digest = data.strip().split(":")
        check("Credential file stores username:salt:hash (16B salt, 32B SHA-256)",
              name == "alice" and len(salt) == 32 and len(digest) == 64)
        s3 = Session(9090); s3.auth("register", "carol", "Secret#123"); s3.sock.close()
        rows = [l.split(":") for l in open(os.path.join(ROOT, "users.txt")).read().split()]
        check("Same password, different users -> different salts and hashes",
              rows[0][1] != rows[1][1] and rows[0][2] != rows[1][2])
    finally:
        server.kill()
    print(f"\n{sum(results)}/{len(results)} tests passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
