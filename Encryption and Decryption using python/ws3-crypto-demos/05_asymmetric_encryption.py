"""
Asymmetric encryption: a public key to lock, a private key to unlock.

Analogy
    A post box on the street. Anyone can drop a letter in through the slot
    (the public key). Only the postman with the key to the box (the private
    key) can open it and take the letters out.

Scenario
    Bob generates a key pair. He publishes his public key for everyone,
    including Eve. Alice encrypts a message with Bob's public key. Only Bob's
    private key can decrypt it. No secret ever travels across the network.

Industry link
    RSA and elliptic curve keys protect HTTPS certificates, SSH logins and
    encrypted email.

Setup
    pip install cryptography

Run
    python 05_asymmetric_encryption.py
"""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

bob_private_key: rsa.RSAPrivateKey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
bob_public_key: rsa.RSAPublicKey = bob_private_key.public_key()

public_pem: str = bob_public_key.public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
).decode()
print("Bob's PUBLIC key (safe to share with anyone):")
print(public_pem[:120] + "...\n")

oaep: padding.OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

message: str = "My bank PIN reminder is in the blue folder"
ciphertext: bytes = bob_public_key.encrypt(message.encode(), oaep)
print(f"Alice encrypts with Bob's public key:\n  {ciphertext.hex()[:64]}...\n")

decrypted: str = bob_private_key.decrypt(ciphertext, oaep).decode()
print(f"Bob decrypts with his PRIVATE key: {decrypted}")

eve_private_key: rsa.RSAPrivateKey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
try:
    eve_private_key.decrypt(ciphertext, oaep)
    print("Eve read the message!")
except ValueError:
    print("Eve uses her own private key: FAILED. Only Bob's private key works.")

print("\nEve also has Bob's public key, but a public key cannot decrypt what it encrypted.")
