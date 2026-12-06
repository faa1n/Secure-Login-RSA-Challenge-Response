# Secure Login with RSA Challenge-Response

Software Security Cryptography course project – approved title **No. 25, Secure Login with RSA
Challenge Response** (topic: Public Key and Hashing).

A user logs in **without sending a password to the server**. At registration the app creates an
RSA-2048 key pair: the private key stays on the user's device (encrypted with the user's password)
and only the public key is stored by the server. To log in, the server sends a fresh random 32-byte
nonce (the challenge). The client signs it with its private key using **RSA-PSS with SHA-256**, and
the server verifies the signature with the stored public key. Each challenge can be used only once
and expires after 60 seconds, so a captured response cannot be replayed.

## Files
| File | Purpose |
|------|---------|
| `app.py` | Desktop application (tkinter GUI): register, log in, attack demonstrations, protocol log |
| `auth_core.py` | Core security logic: key generation, signing, the `AuthServer` (SQLite) and a console demo |
| `test_app.py` | Automated test suite, 15 test cases |
| `requirements.txt` | Required Python package |
| `screenshots/` | Screenshots used in the report |

Folders created when the app runs (not part of the repository):
- `client_keys/` – `<username>_private.pem`, the password-protected private key (the "user device")
- `server_data/users.db` – the server database: usernames, **public** keys, challenges, login log

## Requirements
- Python 3.9 or newer with tkinter (Tk 8.6 recommended)
- `cryptography` library (tested with version 50.0.2)

On macOS, the Python that comes with Apple's Command Line Tools uses the old Tk 8.5, whose windows
may not draw correctly. Use the installer from python.org, or Homebrew:
`brew install python@3.11 python-tk@3.11`.

## Installation
```
pip3 install -r requirements.txt
```

## How to run
```
python3 app.py
```
1. Type a **username** (3–20 letters, digits or `_`) and a **key password** (at least 8 characters),
   then click **1. Register (create RSA keys)**. The key fingerprint (SHA-256) is shown.
2. Type the same username and password and click **2. Log in (sign challenge)**. The protocol log
   shows the challenge, the signature and the server's decision.
3. Security tests:
   - **Replay last login response** – re-sends the last accepted response → rejected.
   - **Log in with a forged key** – signs the challenge with a different private key → rejected.
   - A wrong key password, an invalid username or a missing key file show a safe error message.

The password and the private key are never displayed and never sent to the server.

## Running the tests
```
python3 test_app.py
```
Runs 15 test cases in a temporary folder (your own keys and database are not touched) and ends with
`Result: 15/15 tests passed`.

## Week 2 demo (console)
```
python3 auth_core.py
```
