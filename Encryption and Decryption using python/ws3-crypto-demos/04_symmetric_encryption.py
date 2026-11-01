"""
Symmetric encryption: one shared key locks and unlocks.

Analogy
    A house key. The same key locks the front door and unlocks it.
    You and your flatmate each hold an identical copy. Anyone without
    a copy cannot get in, even if they can see the door.

Scenario
    Alice sends Bob a confidential note. They already share a secret key.
    Alice encrypts with it, Bob decrypts with the same key. Eve, who has a
    different key, intercepts the ciphertext and fails to read it.

Industry link
    Fernet uses AES (the algorithm protecting Wi-Fi, disk encryption and
    HTTPS traffic) and also adds a tamper check.

Setup
    pip install cryptography

Run
    python 04_symmetric_encryption.py
"""

from cryptography.fernet import Fernet, InvalidToken

shared_key: bytes = Fernet.generate_key()
print(f"Shared secret key (Alice and Bob both hold this):\n  {shared_key.decode()}\n")

message: str = "Meet at the library at noon"
alice_cipher: Fernet = Fernet(shared_key)
ciphertext: bytes = alice_cipher.encrypt(message.encode())

print(f"Alice's plaintext : {message}")
print(f"Ciphertext sent   : {ciphertext.decode()[:60]}...\n")

bob_cipher: Fernet = Fernet(shared_key)
decrypted: str = bob_cipher.decrypt(ciphertext).decode()
print(f"Bob decrypts with the same key: {decrypted}")

eve_key: bytes = Fernet.generate_key()
eve_cipher: Fernet = Fernet(eve_key)
try:
    eve_cipher.decrypt(ciphertext)
    print("Eve read the message!")
except InvalidToken:
    print("Eve tries her own key: FAILED. Without the shared key the data is unreadable.")

print("\nThe challenge: how did Alice and Bob share the key safely in the first place?")
print("That is the key exchange problem, solved by asymmetric cryptography (see 05 and 10).")
