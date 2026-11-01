# WS3 Cryptography Demos

Short, practical Python scripts that accompany the WS3 lecture **Introduction to Encryption and Decryption using Python** (Data Security module). Each script tells a small story, prints every step, and explains itself with an analogy in its docstring at the top of the file.

The scripts use no functions or classes, so the code reads from top to bottom like the lecture slides.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Python 3.10 or newer. Scripts 01, 02, 03, 06, 07, 08 and 09 use only the standard library.

## Core demos (follow the lecture order)

| Script | Concept | Scenario |
|---|---|---|
| `01_caesar_cipher.py` | Substitution cipher | Encrypt "we are trapped send help", decrypt the Activity 1 message |
| `02_caesar_brute_force.py` | Key strength and keyspace | Attacker tries all 25 shifts; compare with AES-128 |
| `03_transposition_cipher.py` | Transposition cipher | Encrypt and decrypt "themessengerisdead" with key groups |
| `04_symmetric_encryption.py` | Symmetric encryption (AES via Fernet) | Alice and Bob share one key; Eve fails |
| `05_asymmetric_encryption.py` | Asymmetric encryption (RSA) | Encrypt with Bob's public key, only his private key decrypts |
| `06_hashing_file_integrity.py` | Hashing | Detect a changed mark in an exam results file |
| `07_password_storage.py` | Hashing for passwords | Salted PBKDF2 login check and why plain MD5 fails |
| `08_message_authentication_code.py` | MAC (HMAC-SHA256) | Detect a tampered payment instruction |
| `09_key_distribution_problem.py` | Public key cryptography | Count keys needed for 2 to 10,000 people |
| `10_diffie_hellman.py` | Diffie-Hellman key agreement | Paint-mixing maths by hand, then real X25519 |

Run any of them with:

```bash
python 01_caesar_cipher.py
```

## Industry examples

The `industry_examples` folder shows the same ideas as they are used in real systems.

| Script | Real-world use | Concepts used |
|---|---|---|
| `01_encrypt_customer_data_at_rest.py` | Cloud storage, disk and database encryption | AES-256-GCM, tamper detection |
| `02_verify_software_download.py` | Linux ISO checksums, pip, Docker digests | SHA-256 integrity |
| `03_webhook_signature_hmac.py` | Stripe / GitHub / Shopify webhooks | HMAC-SHA256 |
| `04_digital_signature.py` | Signed software updates, certificates | Ed25519 signatures |
| `05_https_style_secure_channel.py` | HTTPS / TLS 1.3 padlock | X25519 + HKDF + AES-GCM |
| `06_signed_login_token.py` | JSON Web Tokens for logins and APIs | HMAC signing, integrity vs confidentiality |

```bash
cd industry_examples
python 01_encrypt_customer_data_at_rest.py
```

`sample_data/customers.csv` contains fictional customer records for the encryption demo. Scripts that create files clean up after themselves.

## Suggested classroom exercises

1. In `01`, change the key to 7 and decrypt your neighbour's message.
2. In `03`, invent your own key groups and swap ciphertexts with a partner.
3. In `06`, change a single character in the marks file and count how many hash characters change.
4. In `07`, time the login with `iterations` set to 1,000 and then 600,000. Why is slow good here?
5. In `08`, give Mallory the shared key. What can she do now?
6. In `industry_examples/06`, decode the token payload at jwt.io and explain why it is readable.

## Safety note

These scripts are for learning. In production, use well-reviewed libraries (as these scripts do), keep keys in a key management service, and never write your own cryptographic algorithms.
