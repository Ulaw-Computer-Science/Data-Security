"""
Message Authentication Codes (MAC): proving who sent a message and that it was not changed.

Analogy
    A wax seal on a letter made with a stamp only you and your friend own.
    If the seal matches, the letter came from one of you and was not opened
    and rewritten. A forger cannot recreate the seal without the stamp.

Scenario
    Alice sends Bob a payment instruction. They share a secret key. Alice
    attaches an HMAC of the message. Mallory intercepts and changes the
    amount, but cannot produce a valid MAC without the key. Bob detects it.

Key ideas
    - A plain hash proves the data was not changed, but anyone can recompute it.
    - A MAC is a keyed hash: MAC = h(M, K). Only key holders can produce it.
    - Gives integrity AND authentication of origin.

Run
    python 08_message_authentication_code.py
"""

import hashlib
import hmac

shared_key: bytes = b"alice-bob-secret"

print("=== ALICE SENDS ===")
message: str = "Pay Bob £100"
mac: str = hmac.new(shared_key, message.encode(), hashlib.sha256).hexdigest()
print(f"Message : {message}")
print(f"MAC     : {mac}\n")

print("=== BOB RECEIVES (untouched) ===")
received_message: str = message
received_mac: str = mac
bob_mac: str = hmac.new(shared_key, received_message.encode(), hashlib.sha256).hexdigest()
print(f"Bob computes: {bob_mac}")
print(f"Result      : {'VALID, sent by Alice and unchanged' if hmac.compare_digest(bob_mac, received_mac) else 'REJECTED'}\n")

print("=== MALLORY TAMPERS IN TRANSIT ===")
received_message = "Pay Eve £900"
print(f"Mallory changes the message to: {received_message}")
print("She keeps Alice's original MAC because she cannot make a new one without the key.")
bob_mac = hmac.new(shared_key, received_message.encode(), hashlib.sha256).hexdigest()
print(f"Bob computes: {bob_mac}")
print(f"Received MAC: {received_mac}")
print(f"Result      : {'VALID' if hmac.compare_digest(bob_mac, received_mac) else 'REJECTED, message was altered'}\n")

print("=== WHY NOT JUST A HASH? ===")
fake_hash: str = hashlib.sha256(received_message.encode()).hexdigest()
print("With a plain hash, Mallory simply recomputes it for her new message:")
print(f"  {fake_hash}")
print("Bob would accept it. The secret key is what stops the forgery.")
