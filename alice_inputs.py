# -----------------------------
# alice_inputs.py
# -----------------------------
# Вхідні дані від Alice для завдання 8
# (автентифікований обмін ключами ECDH + ECDSA)
# -----------------------------

ALICE_SIGN_PEM = b"""-----BEGIN PUBLIC KEY-----
MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAES/35y89DRx2XEh6pJvCckadQ9Awuys84
HORPVVaDksVxWfSkngYrz/c+HwVS9tV5ivnVwCHxyJ8gTQob/0LDDg==
-----END PUBLIC KEY-----
"""

# Відкритий ключ Alice для узгодження (X25519)
ALICE_X25519_PUB_HEX = (
    b"92ce3bc6d941238da92639c72a7d3bb483d3c18fdca9f42164459a3751638433"
)

# Підпис відкритого ключа Alice для перевірки автентичності
ALICE_SIG_HEX = (
    b"3045022034b7944bf92bfaa2791b5fe929d915add4ee59dbd9e776c1520568fbf2503048022100"
    b"f09c9113f38fadb33b05332eab9a4982f7dda35fb1f503bb46da806c8e8dbaa2"
)
