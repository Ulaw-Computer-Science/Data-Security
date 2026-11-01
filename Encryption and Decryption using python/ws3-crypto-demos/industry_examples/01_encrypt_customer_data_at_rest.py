"""
Industry example: encrypting customer data at rest with AES-256-GCM.

Analogy
    A bank vault for files. The data sits on the disk inside the vault.
    If a thief steals the disk, they get the locked vault, not the money.

Where this happens in industry
    - Cloud storage (AWS S3, Azure Blob, Google Cloud Storage) encrypts every
      object with AES-256.
    - Laptops use BitLocker or FileVault, built on AES.
    - Databases use Transparent Data Encryption.
    - UK GDPR expects personal data to be protected; encrypted data that is
      stolen is far less damaging than plaintext.

Scenario
    A retailer exports customers.csv. Before it is backed up, it is encrypted
    with AES-256-GCM. GCM also detects if anyone edits the encrypted file.

Setup
    pip install cryptography

Run (from inside the industry_examples folder)
    python 01_encrypt_customer_data_at_rest.py
"""

import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

source: Path = Path(__file__).parent / "sample_data" / "customers.csv"
encrypted_file: Path = Path(__file__).parent / "customers.csv.enc"

key: bytes = AESGCM.generate_key(bit_length=256)
print(f"AES-256 key (in industry this lives in a key vault, e.g. AWS KMS or Azure Key Vault):\n  {key.hex()}\n")

plaintext: bytes = source.read_bytes()
print("Original file (first 2 lines):")
print("  " + "\n  ".join(plaintext.decode().splitlines()[:2]) + "\n")

nonce: bytes = os.urandom(12)
ciphertext: bytes = AESGCM(key).encrypt(nonce, plaintext, None)
encrypted_file.write_bytes(nonce + ciphertext)
print(f"Encrypted file written: {encrypted_file.name} ({len(nonce + ciphertext)} bytes)")
print(f"What a thief sees: {ciphertext[:40].hex()}...\n")

stored: bytes = encrypted_file.read_bytes()
restored: bytes = AESGCM(key).decrypt(stored[:12], stored[12:], None)
print(f"Authorised decryption matches original? {restored == plaintext}\n")

tampered: bytearray = bytearray(stored)
tampered[30] ^= 0x01
try:
    AESGCM(key).decrypt(bytes(tampered[:12]), bytes(tampered[12:]), None)
    print("Tampered file accepted.")
except InvalidTag:
    print("One bit of the encrypted file was flipped: decryption REFUSED. GCM detects tampering.")

wrong_key: bytes = AESGCM.generate_key(bit_length=256)
try:
    AESGCM(wrong_key).decrypt(stored[:12], stored[12:], None)
except InvalidTag:
    print("Stolen file with the wrong key: decryption REFUSED.")

encrypted_file.unlink()
