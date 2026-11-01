"""
Caesar Cipher: encrypting and decrypting with a substitution cipher.

Analogy
    Two friends agree a secret rule before sending notes in class:
    "move every letter 3 places forward in the alphabet". Anyone who
    intercepts the note sees nonsense. The friend who knows the rule
    moves every letter 3 places back and reads the message.

Scenario
    A trapped team sends "we are trapped send help" using shift 3.
    The rescue team receives a reply and decrypts it with the same key.

Key ideas
    - Plaintext: the readable message.
    - Key: the number of places to shift (here 3).
    - Ciphertext: the scrambled result.
    - Letters wrap round: x, y, z become A, B, C.

Run
    python 01_caesar_cipher.py
"""

alphabet: str = "abcdefghijklmnopqrstuvwxyz"
key: int = 3

plaintext: str = "we are trapped send help"
ciphertext: str = ""

print("=== ENCRYPTION ===")
print(f"Plaintext : {plaintext}")
print(f"Key       : shift by {key}\n")

for letter in plaintext:
    if letter in alphabet:
        position: int = alphabet.index(letter)
        new_position: int = (position + key) % 26
        new_letter: str = alphabet[new_position].upper()
        print(f"  {letter} (position {position:2}) -> {new_letter} (position {new_position:2})")
        ciphertext += new_letter
    else:
        ciphertext += letter

print(f"\nCiphertext: {ciphertext}")

print("\n=== DECRYPTION (Activity 1) ===")
received: str = "WKH VKLSV DUULYH RQ PRQGDB"
recovered: str = ""

for letter in received.lower():
    if letter in alphabet:
        position = alphabet.index(letter)
        recovered += alphabet[(position - key) % 26]
    else:
        recovered += letter

print(f"Received  : {received}")
print(f"Decrypted : {recovered}")
print("\nThe algorithm (shifting) is public. Only the key (3) is secret: Kerckhoffs' principle.")
