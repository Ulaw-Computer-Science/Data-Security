"""
Diffie-Hellman key agreement: agreeing a shared secret in public.

Analogy (the paint mixing from the lecture video)
    1. Alice and Bob publicly agree a common paint: yellow.
    2. Each secretly picks a colour: Alice red, Bob blue.
    3. Each mixes yellow with their secret: Alice gets orange, Bob gets green.
    4. They swap mixtures in public. Eve sees yellow, orange and green.
    5. Each adds their own secret colour to what they received.
       Both end up with the same brown. Eve cannot "unmix" the paint.

Scenario
    The same steps with small numbers so students can check by hand,
    then the real thing used by HTTPS.

Key ideas
    - Public values: prime p and generator g.
    - Secret values never leave each person.
    - Mixing paint = modular exponentiation, easy forwards, very hard to undo.

Setup
    pip install cryptography

Run
    python 10_diffie_hellman.py
"""

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

print("=== SMALL NUMBERS (check by hand) ===")
p: int = 23
g: int = 5
print(f"Public 'common paint': p = {p}, g = {g}")

alice_secret: int = 6
bob_secret: int = 15
print(f"Alice's secret colour: {alice_secret}  (never sent)")
print(f"Bob's secret colour  : {bob_secret}  (never sent)\n")

alice_mix: int = pow(g, alice_secret, p)
bob_mix: int = pow(g, bob_secret, p)
print(f"Alice mixes: {g}^{alice_secret} mod {p} = {alice_mix}  -> sent publicly")
print(f"Bob mixes  : {g}^{bob_secret} mod {p} = {bob_mix}  -> sent publicly")
print(f"Eve sees   : p={p}, g={g}, {alice_mix}, {bob_mix}\n")

alice_shared: int = pow(bob_mix, alice_secret, p)
bob_shared: int = pow(alice_mix, bob_secret, p)
print(f"Alice computes: {bob_mix}^{alice_secret} mod {p} = {alice_shared}")
print(f"Bob computes  : {alice_mix}^{bob_secret} mod {p} = {bob_shared}")
print(f"Same shared secret? {alice_shared == bob_shared}\n")

print("=== REAL WORLD (X25519, used in TLS 1.3 / HTTPS) ===")
alice_private: X25519PrivateKey = X25519PrivateKey.generate()
bob_private: X25519PrivateKey = X25519PrivateKey.generate()

alice_secret_bytes: bytes = alice_private.exchange(bob_private.public_key())
bob_secret_bytes: bytes = bob_private.exchange(alice_private.public_key())

print(f"Alice's shared secret: {alice_secret_bytes.hex()}")
print(f"Bob's shared secret  : {bob_secret_bytes.hex()}")
print(f"Identical? {alice_secret_bytes == bob_secret_bytes}")
print("\nThis shared secret becomes the symmetric key for the rest of the conversation.")
