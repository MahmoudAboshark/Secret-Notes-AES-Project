# SecretNotes

Secure notes web app built with Flask and SQLite. Every note is encrypted with AES-256-GCM before it is stored, and passwords are hashed with Argon2id and never saved in plain text.

## Cryptography

- Note encryption: AES-256-GCM with a random 96-bit nonce for every note
- Key derivation: scrypt (N = 2^14, r = 8, p = 1) producing a 32-byte key
- Salt: 16 random bytes per user, generated with os.urandom
- Password hashing: Argon2id (argon2-cffi)

## How it works

1. On registration the app stores an Argon2id hash of the password and a random 16-byte encryption salt.
2. When a note is saved, the AES key is derived from the password the user typed plus that salt, a fresh nonce is generated, and only the nonce and the ciphertext are stored.
3. To read a note the user types the password again. The key is re-derived and AES-GCM verifies the authentication tag before returning the plaintext, so a wrong password simply fails the check.

## Project structure

- app.py - Flask routes
- database.py - SQLite access, users and notes tables, Argon2id hashing
- encryption.py - scrypt key derivation and AES-256-GCM encrypt/decrypt
- templates/ - login, register, dashboard, view note
- static/style.css - styling

## Running


pip install flask cryptography argon2-cffi
python app.py


Then open http://127.0.0.1:5000

The secret_notes.db file is created automatically on first run and is not committed to the repository.