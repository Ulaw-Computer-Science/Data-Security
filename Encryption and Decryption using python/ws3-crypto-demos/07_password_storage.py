"""
Protecting passwords with hashing.

Analogy
    A nightclub does not keep a copy of your face, it keeps a stamp pattern
    on your hand. At the door they check the stamp matches. A website should
    never keep your password, only a salted hash of it, and compare hashes
    when you log in.

Scenario
    A user registers with a password. The website stores only a random salt
    and the hash. At login it hashes what was typed and compares. If the
    database leaks, attackers get hashes, not passwords.

Key ideas
    - Salt: random data added per user so two identical passwords give
      different hashes, which defeats precomputed "rainbow" tables.
    - Slow hashing (PBKDF2 with many iterations) makes guessing expensive.
    - Industry uses bcrypt, scrypt, Argon2 or PBKDF2 for passwords, never
      plain MD5 or SHA-256.

Run
    python 07_password_storage.py
"""

import hashlib
import hmac
import os

iterations: int = 600_000

print("=== REGISTRATION ===")
password: str = "Sunshine2026!"
salt: bytes = os.urandom(16)
stored_hash: bytes = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)

print(f"User chose password : {password}")
print("Database stores ONLY:")
print(f"  salt : {salt.hex()}")
print(f"  hash : {stored_hash.hex()}\n")

print("=== LOGIN ATTEMPTS ===")
for attempt in ["sunshine2026!", "Sunshine2026!"]:
    attempt_hash: bytes = hashlib.pbkdf2_hmac("sha256", attempt.encode(), salt, iterations)
    result: str = "ACCESS GRANTED" if hmac.compare_digest(attempt_hash, stored_hash) else "ACCESS DENIED"
    print(f"  typed {attempt!r:18} -> {result}")

print("\n=== WHY SALT MATTERS ===")
salt_a: bytes = os.urandom(16)
salt_b: bytes = os.urandom(16)
hash_a: str = hashlib.pbkdf2_hmac("sha256", b"password123", salt_a, iterations).hex()
hash_b: str = hashlib.pbkdf2_hmac("sha256", b"password123", salt_b, iterations).hex()
print("Two users both choose 'password123':")
print(f"  user A hash: {hash_a[:32]}...")
print(f"  user B hash: {hash_b[:32]}...")
print("Different hashes, so an attacker cannot tell they share a password.")

print("\n=== THE WRONG WAY ===")
unsalted: str = hashlib.md5(b"password123").hexdigest()
print(f"Plain MD5 of 'password123' is always {unsalted}")
print("Search that value online and the password appears instantly. Never store passwords like this.")
