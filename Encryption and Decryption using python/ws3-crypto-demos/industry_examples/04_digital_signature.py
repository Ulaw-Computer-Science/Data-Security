"""
Industry example: digital signatures with Ed25519.

Analogy
    A handwritten signature that nobody can forge and that breaks if the
    document is changed after signing. Only you can sign (private key),
    but anyone can check the signature (public key).

Where this happens in industry
    - Software updates on Windows, macOS, Android and iOS are signed by the
      vendor; your device refuses unsigned or altered updates.
    - Git commits and releases can be signed.
    - HTTPS certificates are signed by Certificate Authorities.
    - UK e-signature services for contracts use the same idea.

How it works
    1. Hash the document (see hashing).
    2. Sign the hash with the PRIVATE key.
    3. Anyone verifies with the PUBLIC key. A MAC needs a shared secret;
       a signature does not, so it also proves who signed (non-repudiation).

Scenario
    A software company signs a release note. A customer verifies it.
    An attacker edits the version number and the verification fails.

Setup
    pip install cryptography

Run (from inside the industry_examples folder)
    python 04_digital_signature.py
"""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

vendor_private_key: Ed25519PrivateKey = Ed25519PrivateKey.generate()
vendor_public_key: Ed25519PublicKey = vendor_private_key.public_key()

release: bytes = b"Release v3.4.0 | file: setup.exe | sha256: 5f2b...e91c | approved by Security Team"
signature: bytes = vendor_private_key.sign(release)

print("Vendor signs the release with its PRIVATE key:")
print(f"  document : {release.decode()}")
print(f"  signature: {signature.hex()[:64]}...\n")

print("Customer verifies with the vendor's PUBLIC key:")
try:
    vendor_public_key.verify(signature, release)
    print("  Genuine document: SIGNATURE VALID\n")
except InvalidSignature:
    print("  Genuine document: SIGNATURE INVALID\n")

tampered: bytes = release.replace(b"v3.4.0", b"v3.4.1")
print("Attacker changes the version number and reuses the signature:")
try:
    vendor_public_key.verify(signature, tampered)
    print("  Tampered document: SIGNATURE VALID")
except InvalidSignature:
    print("  Tampered document: SIGNATURE INVALID, update blocked")

attacker_key: Ed25519PrivateKey = Ed25519PrivateKey.generate()
fake_signature: bytes = attacker_key.sign(tampered)
try:
    vendor_public_key.verify(fake_signature, tampered)
    print("  Attacker's own signature: ACCEPTED")
except InvalidSignature:
    print("  Attacker signs with their own key: REJECTED, it is not the vendor's key")
