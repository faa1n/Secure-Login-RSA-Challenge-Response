"""
Core security logic for the Secure Login with RSA Challenge-Response project.

The idea: the user never sends a password over the "network". At registration
the client creates an RSA-2048 key pair and gives only the PUBLIC key to the
server. To log in, the server sends a fresh random nonce (the challenge); the
client signs it with its PRIVATE key (RSA-PSS + SHA-256) and the server checks
the signature with the stored public key. Each challenge is single-use and
expires after a short time, so a recorded response cannot be replayed.

Run this file directly for the console demonstration of the core operation:
    python3 auth_core.py
"""
import os
import re
import time
import sqlite3
import hashlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature

RSA_KEY_SIZE = 2048
NONCE_BYTES = 32                 # 256-bit random challenge
CHALLENGE_TTL_SECONDS = 60       # a challenge is only valid for one minute
MIN_PASSWORD_LENGTH = 8
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,20}\Z")
PROTOCOL_LABEL = b"RSA-CHALLENGE-LOGIN-v1"

# RSA-PSS with SHA-256: the recommended (randomised) RSA signature scheme
PSS_PADDING = padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                          salt_length=padding.PSS.MAX_LENGTH)


class AuthError(Exception):
    """An error whose message is safe to show to the user (no secrets inside)."""


# ---------------------------------------------------------------- validation

def validate_username(username):
    if not username:
        raise AuthError("Please enter a username.")
    if not USERNAME_PATTERN.match(username):
        raise AuthError("Username must be 3-20 characters: letters, digits or _ only.")
    return username


def validate_new_password(password):
    if not password or len(password.strip()) < MIN_PASSWORD_LENGTH:
        raise AuthError(f"The key password must have at least {MIN_PASSWORD_LENGTH} characters.")
    return password


# ------------------------------------------------------- client-side crypto

def generate_key_pair():
    """Create a new RSA-2048 key pair (public exponent 65537)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
    return private_key, private_key.public_key()


def private_key_to_pem(private_key, password):
    """Serialise the private key as PKCS#8 PEM  , encrypted with the user's password."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode()))


def public_key_to_pem(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo)



def load_private_key(pem_data, password):
    """Unlock a password-protected private key. Wrong password -> AuthError."""
    try:
        return serialization.load_pem_private_key(pem_data, password=password.encode())
    except (ValueError, TypeError):
        raise AuthError("Could not unlock the private key: wrong password or damaged key file.")


def key_fingerprint(public_pem):
    """SHA-256 fingerprint of a public key, shown so the user can recognise their key."""
    public_key = serialization.load_pem_public_key(public_pem)
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = hashlib.sha256(der).hexdigest()
    return ":".join(digest[i:i + 4] for i in range(0, 32, 4))


def build_signed_message(server_id, username, challenge_id, nonce):
    """The exact bytes that are signed. Binding the server, the user and the
    challenge id stops a signature from being reused anywhere else."""
    return b"|".join([PROTOCOL_LABEL, server_id.encode(), username.encode(),
                      challenge_id.encode(), nonce])

# LOGIN_V1|server_123|ahmad|challenge_456|random_bytes

def sign_challenge(private_key, message):
    """Client response: RSA-PSS signature over SHA-256 of the message."""
    return private_key.sign(message, PSS_PADDING, hashes.SHA256())





# --------------------------------------------------------------- the server

class LoginResult:
    def __init__(self, ok, reason):
        self.ok = ok
        self.reason = reason


class AuthServer:
    """Simulated login server. It stores only usernames and PUBLIC keys
    in a local SQLite database - never a password or a private key."""

    def __init__(self, db_path, server_id="secure-login-server", ttl=CHALLENGE_TTL_SECONDS,
                 clock=time.time):
        self.server_id = server_id
        self.ttl = ttl
        self.clock = clock
        self.db = sqlite3.connect(db_path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                username     TEXT PRIMARY KEY,
                public_key   TEXT NOT NULL,
                fingerprint  TEXT NOT NULL,
                created_at   REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS challenges (
                challenge_id TEXT PRIMARY KEY,
                username     TEXT NOT NULL,
                nonce        BLOB NOT NULL,
                issued_at    REAL NOT NULL,
                used         INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS login_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                username     TEXT NOT NULL,
                time         REAL NOT NULL,
                result       TEXT NOT NULL);
        """)
        self.db.commit()

    def close(self):
        self.db.close()

    def is_registered(self, username):
        row = self.db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
        return row is not None

    def register(self, username, public_pem):
        """Store a new user's public key. Parameterised SQL prevents injection."""
        validate_username(username)
        if self.is_registered(username):
            raise AuthError(f"The username '{username}' is already registered.")
        try:
            public_key = serialization.load_pem_public_key(public_pem)
        except ValueError:
            raise AuthError("The public key is not a valid PEM key.")
        if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < RSA_KEY_SIZE:
            raise AuthError("Only RSA public keys of at least 2048 bits are accepted.")
        fingerprint = key_fingerprint(public_pem)
        self.db.execute("INSERT INTO users VALUES (?, ?, ?, ?)",
                        (username, public_pem.decode(), fingerprint, self.clock()))
        self.db.commit()
        return fingerprint

    def issue_challenge(self, username):
        """Step 1 of login: a fresh random nonce. A challenge is issued even for
        unknown usernames, so the server does not reveal which accounts exist."""
        validate_username(username)
        challenge_id = os.urandom(16).hex()
        nonce = os.urandom(NONCE_BYTES)
        self.db.execute("INSERT INTO challenges VALUES (?, ?, ?, ?, 0)",
                        (challenge_id, username, nonce, self.clock()))
        self.db.commit()
        return challenge_id, nonce

    def verify_response(self, username, challenge_id, signature):
        """Step 3 of login: check the signed challenge."""
        row = self.db.execute(
            "SELECT username, nonce, issued_at, used FROM challenges WHERE challenge_id = ?",
            (challenge_id,)).fetchone()
        if row is None or row[0] != username:
            return self._finish(username, False, "Unknown challenge.")
        _, nonce, issued_at, used = row
        if used:
            return self._finish(username, False,
                                "This challenge was already used (replay attack rejected).")
        # single use: burn the challenge before any other check
        self.db.execute("UPDATE challenges SET used = 1 WHERE challenge_id = ?", (challenge_id,))
        self.db.commit()
        if not 0 <= self.clock() - issued_at <= self.ttl:
            return self._finish(username, False, "The challenge has expired. Please try again.")
        user = self.db.execute("SELECT public_key FROM users WHERE username = ?",
                               (username,)).fetchone()
        if user is None:
            return self._finish(username, False, "Login failed: invalid username or signature.")
        public_key = serialization.load_pem_public_key(user[0].encode())
        message = build_signed_message(self.server_id, username, challenge_id, nonce)
        try:
            public_key.verify(signature, message, PSS_PADDING, hashes.SHA256())
        except InvalidSignature:
            return self._finish(username, False, "Login failed: invalid username or signature.")
        return self._finish(username, True, "Signature verified. Access granted.")

    def _finish(self, username, ok, reason):
        self.db.execute("INSERT INTO login_log (username, time, result) VALUES (?, ?, ?)",
                        (username, self.clock(), "SUCCESS" if ok else "FAIL: " + reason))
        self.db.commit()
        return LoginResult(ok, reason)


# ------------------------------------------------- Week 2 console demonstration

if __name__ == "__main__":
    print("=== Week 2: RSA challenge-response core demo ===\n")
    server = AuthServer(":memory:")

    private_key, public_key = generate_key_pair()
    fp = server.register("alice", public_key_to_pem(public_key))
    print(f"[register] alice registered, public key fingerprint {fp}")

    challenge_id, nonce = server.issue_challenge("alice")
    print(f"[server]   challenge {challenge_id[:8]}..., nonce = {nonce.hex()[:32]}...")

    message = build_signed_message(server.server_id, "alice", challenge_id, nonce)
    signature = sign_challenge(private_key, message)
    print(f"[client]   RSA-PSS signature ({len(signature)} bytes) = {signature.hex()[:32]}...")

    result = server.verify_response("alice", challenge_id, signature)
    print(f"[server]   login 1 -> {result.ok}: {result.reason}")

    result = server.verify_response("alice", challenge_id, signature)
    print(f"[attacker] replay  -> {result.ok}: {result.reason}")

    attacker_key, _ = generate_key_pair()
    challenge_id, nonce = server.issue_challenge("alice")
    forged = sign_challenge(attacker_key,
                            build_signed_message(server.server_id, "alice", challenge_id, nonce))
    result = server.verify_response("alice", challenge_id, forged)
    print(f"[attacker] wrong private key -> {result.ok}: {result.reason}")
    print("\n[SUCCESS] Challenge-response login works and attacks are rejected.")
