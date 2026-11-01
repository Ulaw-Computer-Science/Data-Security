"""
Industry example: verifying a payment webhook with HMAC-SHA256.

Analogy
    A courier delivering a parcel with a secret password agreed in advance.
    If the courier cannot give the password, you do not accept the parcel,
    however official they look.

Where this happens in industry
    Payment and developer platforms (Stripe, GitHub, Shopify, Slack) call
    your server when something happens, for example "payment succeeded".
    They sign every request with HMAC-SHA256 using a secret shared with you,
    sent in a header such as X-Hub-Signature-256. Your server must check it,
    otherwise anyone could fake a "payment succeeded" message.

Scenario
    The payment provider sends a genuine webhook. Then an attacker sends a
    forged one marking an unpaid order as paid. Only the genuine one passes.

Run (from inside the industry_examples folder)
    python 03_webhook_signature_hmac.py
"""

import hashlib
import hmac
import json

webhook_secret: bytes = b"whsec_shared_between_shop_and_payment_provider"

print("=== GENUINE WEBHOOK FROM PAYMENT PROVIDER ===")
genuine_body: str = json.dumps({"event": "payment.succeeded", "order_id": "ORD-7731", "amount_gbp": 49.99})
genuine_signature: str = "sha256=" + hmac.new(webhook_secret, genuine_body.encode(), hashlib.sha256).hexdigest()
print(f"Body   : {genuine_body}")
print(f"Header : X-Signature: {genuine_signature}\n")

print("=== FORGED WEBHOOK FROM ATTACKER ===")
forged_body: str = json.dumps({"event": "payment.succeeded", "order_id": "ORD-9999", "amount_gbp": 2499.00})
forged_signature: str = "sha256=" + hashlib.sha256(forged_body.encode()).hexdigest()
print(f"Body   : {forged_body}")
print(f"Header : X-Signature: {forged_signature}")
print("The attacker does not know the secret, so they try a plain hash instead.\n")

print("=== SHOP SERVER CHECKS EACH REQUEST ===")
for label, body, signature in [("genuine", genuine_body, genuine_signature), ("forged", forged_body, forged_signature)]:
    expected: str = "sha256=" + hmac.new(webhook_secret, body.encode(), hashlib.sha256).hexdigest()
    accepted: bool = hmac.compare_digest(expected, signature)
    order: str = json.loads(body)["order_id"]
    print(f"  {label:8} {order}: {'ACCEPTED, mark order as paid' if accepted else 'REJECTED, signature invalid'}")

print("\nhmac.compare_digest is used instead of == so attackers cannot learn the")
print("signature from tiny timing differences (a timing attack).")
