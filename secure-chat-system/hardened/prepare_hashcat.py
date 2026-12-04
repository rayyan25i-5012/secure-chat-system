import base64
import crypto_utils as cu

TARGET_USERNAME = "test"

with open("users.txt", "r") as source:
    lines = source.readlines()

found = False

with open("hashcat_input.txt", "w") as output:
    for line in lines:
        parts = line.strip().split(":")

        if len(parts) != 3:
            continue

        username, salt_hex, digest_hex = parts

        if username != TARGET_USERNAME:
            continue

        salt = bytes.fromhex(salt_hex)
        digest = bytes.fromhex(digest_hex)

        salt_b64 = base64.b64encode(salt).decode("ascii")
        digest_b64 = base64.b64encode(digest).decode("ascii")

        output.write(
            f"sha256:{cu.PBKDF2_ITERATIONS}:"
            f"{salt_b64}:{digest_b64}\n"
        )

        found = True

if found:
    print("Hardened PBKDF2 hash prepared for test account.")
    print("Hashcat mode: 10900")
else:
    print(f"Account '{TARGET_USERNAME}' was not found.")