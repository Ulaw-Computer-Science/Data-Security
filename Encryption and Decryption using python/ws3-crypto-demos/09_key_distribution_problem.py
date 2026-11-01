"""
The key distribution problem: why symmetric keys do not scale.

Analogy
    Imagine every pair of people in a class needing their own private
    padlock and key to swap notes. With 3 people that is easy. With a
    whole university it becomes thousands of keys to make, hand out and
    keep safe.

Scenario
    Count the keys needed when everyone must talk privately with everyone
    else, using shared secret keys versus public/private key pairs.

Key ideas
    - Symmetric: one shared key per pair = n(n-1)/2 keys, each person holds n-1.
    - Asymmetric: one key pair per person = n pairs, each person keeps 1 private key.

Run
    python 09_key_distribution_problem.py
"""

print(f"{'People':>8} | {'Shared secret keys':>19} | {'Keys each person holds':>23} | {'Key pairs (public key)':>22}")
print("-" * 82)

for people in [2, 3, 4, 10, 100, 1000, 10000]:
    shared_keys: int = people * (people - 1) // 2
    per_person: int = people - 1
    key_pairs: int = people
    print(f"{people:>8,} | {shared_keys:>19,} | {per_person:>23,} | {key_pairs:>22,}")

print("\nWith 100 people: 4,950 shared secrets, each person must protect 99 keys.")
print("With public key cryptography: 100 key pairs, each person protects just 1 private key.")
print("\nPublic key cryptography still has to solve two problems:")
print("  1. Key exchange   : how two parties agree a key safely (see 10_diffie_hellman.py)")
print("  2. Authentication : how you know a public key really belongs to that person (certificates / PKI)")
