"""
Transposition cipher: same letters, different order.

Analogy
    Shuffling the pages of a letter in an order only you and your friend
    know. Every word is still there, but nobody else can read it in the
    right order. Your friend uses the same page order to put it back.

Scenario
    The message "themessengerisdead" is split into groups of 5.
    Each group has its own key saying which letter goes in each slot.
    Key 54321 means: slot 1 takes letter 5, slot 2 takes letter 4, ...

Key ideas
    - Substitution changes the letters. Transposition changes their order.
    - To decrypt you need three things: ciphertext, key and group size.

Run
    python 03_transposition_cipher.py
"""

plaintext: str = "themessengerisdead"
group_size: int = 5
keys: list[str] = ["54321", "31524", "12435", "321"]

groups: list[str] = [plaintext[i:i + group_size] for i in range(0, len(plaintext), group_size)]

print("=== ENCRYPTION ===")
print(f"Plaintext : {plaintext}")
print(f"Groups    : {' '.join(groups)}")
print(f"Key       : {' '.join(keys)}\n")

cipher_groups: list[str] = []
for group, key in zip(groups, keys):
    scrambled: str = ""
    for digit in key:
        scrambled += group[int(digit) - 1]
    print(f"  {group:5} with key {key:5} -> {scrambled}")
    cipher_groups.append(scrambled)

ciphertext: str = " ".join(cipher_groups)
print(f"\nCiphertext: {ciphertext}")

print("\n=== DECRYPTION ===")
recovered: str = ""
for scrambled, key in zip(cipher_groups, keys):
    slots: list[str] = [""] * len(key)
    for position, digit in enumerate(key):
        slots[int(digit) - 1] = scrambled[position]
    restored: str = "".join(slots)
    print(f"  {scrambled:5} with key {key:5} -> {restored}")
    recovered += restored

print(f"\nPlaintext : {recovered}")
print(f"Same letters? {sorted(plaintext) == sorted(ciphertext.replace(' ', ''))}")
