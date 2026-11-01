"""
Industry example: a signed login token (the idea behind JWTs).

Analogy
    A festival wristband with a hologram. It says who you are and which
    areas you can enter. You could draw "VIP" on it, but the hologram would
    no longer match, so security turns you away.

Where this happens in industry
    After you log in, many websites and APIs give your browser a JSON Web
    Token (JWT) such as header.payload.signature. The payload is only
    Base64 encoded, so anyone can READ it, but it is signed with
    HMAC-SHA256 so nobody can CHANGE it without the server's secret.

Scenario
    A server issues a token saying Ben is a "student". Ben edits his token
    to say "admin". The server checks the signature and rejects it.

Run (from inside the industry_examples folder)
    python 06_signed_login_token.py
"""

import base64
import hashlib
import hmac
import json

server_secret: bytes = b"server-only-signing-secret"

header: str = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
payload: str = base64.urlsafe_b64encode(json.dumps({"user": "ben", "role": "student"}).encode()).decode().rstrip("=")
signature: str = base64.urlsafe_b64encode(
    hmac.new(server_secret, f"{header}.{payload}".encode(), hashlib.sha256).digest()
).decode().rstrip("=")
token: str = f"{header}.{payload}.{signature}"

print("=== SERVER ISSUES TOKEN AT LOGIN ===")
print(f"{token}\n")
print("Anyone can decode the payload (it is NOT encrypted):")
print(f"  {base64.urlsafe_b64decode(payload + '==').decode()}\n")

forged_payload: str = base64.urlsafe_b64encode(json.dumps({"user": "ben", "role": "admin"}).encode()).decode().rstrip("=")
forged_token: str = f"{header}.{forged_payload}.{signature}"
print("=== BEN EDITS HIS TOKEN ===")
print(f"Changed role to admin:\n{forged_token}\n")

print("=== SERVER CHECKS EACH TOKEN ===")
for label, candidate in [("original", token), ("edited", forged_token)]:
    head, body, sig = candidate.split(".")
    expected: str = base64.urlsafe_b64encode(
        hmac.new(server_secret, f"{head}.{body}".encode(), hashlib.sha256).digest()
    ).decode().rstrip("=")
    claims: dict = json.loads(base64.urlsafe_b64decode(body + "=="))
    if hmac.compare_digest(expected, sig):
        print(f"  {label:8}: VALID, welcome {claims['user']} ({claims['role']})")
    else:
        print(f"  {label:8}: INVALID SIGNATURE, access denied")

print("\nLesson: signing gives integrity, not confidentiality. Never put secrets in a JWT payload.")
