"""
Brute force: why a small keyspace is weak.

Analogy
    A padlock with only 25 possible combinations. A thief does not need
    to be clever, they just try every combination until it opens. That
    takes seconds. A lock with 2^128 combinations would outlast the
    universe.

Scenario
    An attacker intercepts "WKH VKLSV DUULYH RQ PRQGDB". They know a
    Caesar cipher was used but not the shift. They try every possible
    key (1 to 25) and look for readable English.

What to look for
    Only one line makes sense. That line reveals both the message and
    the key. Compare 25 keys with a modern 128-bit key printed at the end.

Run
    python 02_caesar_brute_force.py
"""

alphabet: str = "abcdefghijklmnopqrstuvwxyz"
intercepted: str = "WKH VKLSV DUULYH RQ PRQGDB"

print(f"Intercepted: {intercepted}\n")
print("Trying every key...\n")

for key in range(1, 26):
    attempt: str = ""
    for letter in intercepted.lower():
        if letter in alphabet:
            attempt += alphabet[(alphabet.index(letter) - key) % 26]
        else:
            attempt += letter
    marker: str = "   <-- readable English!" if attempt.startswith("the ") else ""
    print(f"  key {key:2}: {attempt}{marker}")

caesar_keys: int = 25
aes_keys: int = 2 ** 128
guesses_per_second: int = 1_000_000_000_000
seconds_per_year: int = 60 * 60 * 24 * 365
years: float = aes_keys / guesses_per_second / seconds_per_year

print(f"\nCaesar keyspace : {caesar_keys} keys")
print(f"AES-128 keyspace: {aes_keys:,} keys")
print(f"At a trillion guesses per second, AES-128 takes about {years:.2e} years to search.")
