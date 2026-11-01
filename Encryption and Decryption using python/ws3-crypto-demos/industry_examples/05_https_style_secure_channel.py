"""
Industry example: how HTTPS combines asymmetric and symmetric cryptography.

Analogy
    Two strangers want a private phone line. First they use a clever public
    trick to agree a code word nobody else can work out (key agreement).
    Then they use that code word to scramble the rest of the call quickly
    (symmetric encryption).

Where this happens in industry
    Every time a browser shows the padlock icon. TLS 1.3 uses:
    - X25519 (Diffie-Hellman) to agree a shared secret,
    - HKDF to turn that secret into encryption keys,
    - AES-GCM to encrypt the actual web traffic,
    - a certificate signature to prove the server's identity (see 04).

Scenario
    A browser and a bank's server agree a key in public, then exchange an
    encrypted login request. An eavesdropper on the Wi-Fi sees only noise.

Setup
    pip install cryptography

Run (from inside the industry_examples folder)
    python 05_https_style_secure_channel.py
"""

import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

print("=== STEP 1: KEY AGREEMENT (asymmetric) ===")
browser_private: X25519PrivateKey = X25519PrivateKey.generate()
server_private: X25519PrivateKey = X25519PrivateKey.generate()
browser_public_bytes: bytes = browser_private.public_key().public_bytes_raw()
server_public_bytes: bytes = server_private.public_key().public_bytes_raw()
print(f"Browser sends public key: {browser_public_bytes.hex()}")
print(f"Server sends public key : {server_public_bytes.hex()}")
print("An eavesdropper sees both public keys, which is fine.\n")

browser_shared: bytes = browser_private.exchange(server_private.public_key())
server_shared: bytes = server_private.exchange(browser_private.public_key())
print(f"Both sides computed the same secret? {browser_shared == server_shared}\n")

print("=== STEP 2: DERIVE A SESSION KEY ===")
session_key: bytes = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"demo tls session").derive(browser_shared)
print(f"AES-256 session key: {session_key.hex()}\n")

print("=== STEP 3: ENCRYPTED TRAFFIC (symmetric) ===")
request: bytes = b"POST /login username=amara&password=Sunshine2026!"
nonce: bytes = os.urandom(12)
on_the_wire: bytes = AESGCM(session_key).encrypt(nonce, request, None)
print(f"Browser sends  : {request.decode()}")
print(f"Wi-Fi sniffer sees: {on_the_wire.hex()[:72]}...")

server_session_key: bytes = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"demo tls session").derive(server_shared)
received: bytes = AESGCM(server_session_key).decrypt(nonce, on_the_wire, None)
print(f"Server decrypts: {received.decode()}\n")

print("Asymmetric crypto solved the key exchange problem.")
print("Symmetric crypto then does the heavy lifting because it is much faster.")
