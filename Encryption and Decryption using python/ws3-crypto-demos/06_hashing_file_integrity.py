"""
Hashing: detecting if someone has changed a file.

Analogy
    A fingerprint for data. Every file has its own fingerprint. If even one
    character changes, the fingerprint changes completely. You cannot
    rebuild the person from the fingerprint, just as you cannot rebuild the
    file from its hash.

Scenario
    An exam board stores the final marks file and records its SHA-256 hash.
    Later, someone quietly edits one mark. Re-hashing the file reveals the
    change immediately.

What to look for
    - Same file, same hash, every time.
    - One small edit gives a completely different hash.
    - The hash is always 64 hex characters (256 bits), whatever the file size.

Run
    python 06_hashing_file_integrity.py
"""

import hashlib
from pathlib import Path

marks_file: Path = Path("exam_marks.csv")
marks_file.write_text("student,mark\nAmara,62\nBen,71\nChloe,58\n")

original_hash: str = hashlib.sha256(marks_file.read_bytes()).hexdigest()
print(f"File created: {marks_file}")
print(f"Recorded SHA-256 hash:\n  {original_hash}\n")

check_hash: str = hashlib.sha256(marks_file.read_bytes()).hexdigest()
print(f"Check again (no changes): {'MATCH, file is unchanged' if check_hash == original_hash else 'CHANGED'}")

print("\nSomeone changes Chloe's mark from 58 to 68...")
marks_file.write_text("student,mark\nAmara,62\nBen,71\nChloe,68\n")

new_hash: str = hashlib.sha256(marks_file.read_bytes()).hexdigest()
print(f"New SHA-256 hash:\n  {new_hash}\n")

if new_hash == original_hash:
    print("Result: file is unchanged.")
else:
    differing: int = sum(1 for a, b in zip(original_hash, new_hash) if a != b)
    print(f"Result: TAMPERING DETECTED. {differing} of 64 hash characters changed from a one-digit edit.")

print("\nHash lengths for the same file:")
for name in ["md5", "sha1", "sha256", "sha512"]:
    digest: str = hashlib.new(name, marks_file.read_bytes()).hexdigest()
    status: str = "broken, do not use for security" if name in ("md5", "sha1") else "secure"
    print(f"  {name:7} {len(digest) * 4:3} bits  ({status})")

marks_file.unlink()
