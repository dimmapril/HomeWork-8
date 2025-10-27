# -----------------------------
# bob_main.py
# -----------------------------
# Реалізація автентифікованого узгодження ключа (ECDH + ECDSA)
# з боку Bob
# -----------------------------

from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.asymmetric import utils
from cryptography.exceptions import InvalidSignature
from binascii import unhexlify, hexlify
from alice_inputs import ALICE_SIGN_PEM, ALICE_X25519_PUB_HEX, ALICE_SIG_HEX

# === 1. Завантаження відкритого ключа Alice для підпису ===
alice_pub_sign_key = serialization.load_pem_public_key(ALICE_SIGN_PEM)

# === 2. Перевірка підпису Alice (ECDSA over SECP256K1) ===
try:
    alice_pub_sign_key.verify(
        unhexlify(ALICE_SIG_HEX),
        unhexlify(ALICE_X25519_PUB_HEX),
        ec.ECDSA(hashes.SHA256())
    )
    print("[+] Підпис Alice підтверджено — ключ автентичний.")
except InvalidSignature:
    print("[-] Помилка: підпис Alice невалідний!")
    exit()

# === 3. Генерація ключової пари Bob для підпису (ECDSA SECP256K1) ===
bob_sign_priv = ec.generate_private_key(ec.SECP256K1())
bob_sign_pub = bob_sign_priv.public_key()

# Збереження публічного ключа у форматі PEM
bob_sign_pub_pem = bob_sign_pub.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

# === 4. Генерація ключової пари для узгодження (X25519) ===
bob_ecdh_priv = x25519.X25519PrivateKey.generate()
bob_ecdh_pub = bob_ecdh_priv.public_key()

# Публічний ключ Bob у форматі hex
bob_ecdh_pub_hex = hexlify(bob_ecdh_pub.public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw
))

# === 5. Створення підпису на відкритий ключ Bob (Y) ===
signature_bob = bob_sign_priv.sign(
    bob_ecdh_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    ),
    ec.ECDSA(hashes.SHA256())
)

# === 6. Виведення результатів ===
print("\n=== РЕЗУЛЬТАТИ ДЛЯ ПЕРЕДАЧІ ALICE ===")
print("1️⃣ Відкритий ключ підпису Bob (PEM):\n", bob_sign_pub_pem.decode())
print("2️⃣ Відкритий ключ ECDH (Y) [hex]:", bob_ecdh_pub_hex.decode())
print("3️⃣ Підпис Y [hex]:", hexlify(signature_bob).decode())

# === 7. Збереження результатів у файл ===
with open("results_bob.txt", "w") as f:
    f.write("1) Відкритий ключ підпису Bob (PEM):\n")
    f.write(bob_sign_pub_pem.decode() + "\n\n")
    f.write("2) Відкритий ключ ECDH (Y) [hex]:\n")
    f.write(bob_ecdh_pub_hex.decode() + "\n\n")
    f.write("3) Підпис Y [hex]:\n")
    f.write(hexlify(signature_bob).decode() + "\n")

print("\n[+] Дані збережено у файл results_bob.txt")
