"""
Automated test cases for the Secure Login with RSA Challenge-Response project.

The real SecureLoginApp and AuthServer are used. The only things replaced are
the Yes/No dialog and, for the expiry test, the clock. Every test runs in a
temporary folder, so your own client_keys/ and server_data/ are never touched.

Run:  python3 test_app.py
"""
import os
import sys
import shutil
import sqlite3
import tempfile
import warnings
from contextlib import closing
import tkinter as tk
from unittest import mock

warnings.filterwarnings("ignore")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app          # noqa: E402
import auth_core as core  # noqa: E402

PASSWORD = "Test-Pass-2026"      # test value, used only inside the temporary folder
RESULTS = []


class FakeClock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


def record(tc, name, expected, actual, passed):
    RESULTS.append(passed)
    print(f"[{'PASS' if passed else 'FAIL'}] {tc} {name}")
    print(f"       expected: {expected}")
    print(f"       actual  : {actual}\n")


def fill(gui, username, password=PASSWORD):
    gui.username_var.set(username)
    gui.password_var.set(password)


def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def read_db(path, action):
    """Open the server database, run one action on it and close it again."""
    with closing(sqlite3.connect(path)) as db:
        return action(db)


def main():
    root = tk.Tk()
    root.withdraw()
    work = tempfile.mkdtemp(prefix="rsa_login_tests_")
    clock = FakeClock()
    # the Yes/No dialog never opens during tests: "No" keeps an existing key
    dialog = mock.patch.object(app.messagebox, "askyesno", return_value=False)
    dialog.start()
    try:
        gui = app.SecureLoginApp(root, base_dir=work, clock=clock)
        server = gui.server
        db_path = os.path.join(work, "server_data", "users.db")
        statuses = []                          # every status message shown, checked in TC-15
        show_status = gui.set_status
        gui.set_status = lambda kind, text: (statuses.append(text), show_status(kind, text))

        # TC-01 normal: registration
        fill(gui, "alice")
        gui.register()
        key_file = gui.key_path("alice")
        pem = read_file(key_file) if os.path.exists(key_file) else b""
        db_text = str(read_db(db_path, lambda db: db.execute("SELECT * FROM users").fetchall()))
        ok = (gui.last_status[0] == "ok" and b"ENCRYPTED PRIVATE KEY" in pem
              and "PUBLIC KEY" in db_text and "PRIVATE" not in db_text)
        record("TC-01", "Register a new user",
               "Key pair created, private key encrypted, server stores public key only",
               f"status={gui.last_status[0]}, private.pem encrypted={b'ENCRYPTED' in pem}, "
               f"server has private key={'PRIVATE' in db_text}", ok)

        # TC-02 normal: login with the correct password
        fill(gui, "alice")
        gui.login()
        record("TC-02", "Log in with the correct key and password", "Access granted",
               gui.last_status[1], gui.last_status[0] == "ok" and "granted" in gui.last_status[1])

        # TC-03 wrong secret: wrong password for the private key
        fill(gui, "alice", "wrong-password")
        gui.login()
        record("TC-03", "Wrong key password", "Key not unlocked, nothing signed, access denied",
               gui.last_status[1],
               gui.last_status[0] == "error" and "wrong password" in gui.last_status[1])

        # TC-04 wrong key: attacker signs alice's challenge with another private key
        fill(gui, "alice")
        gui.forged_login()
        record("TC-04", "Impersonation with a different private key", "Signature rejected",
               gui.last_status[1],
               gui.last_status[0] == "error"
               and "invalid username or signature" in gui.last_status[1])

        # TC-05 replay: re-send a response that was already accepted
        fill(gui, "alice")
        gui.login()
        gui.replay_last_login()
        record("TC-05", "Replay a captured login response", "Rejected: challenge already used",
               gui.last_status[1], gui.last_status[0] == "error" and "replay" in gui.last_status[1])

        # TC-06 expired challenge (clock moved past the 60 s limit)
        private_key = core.load_private_key(read_file(key_file), PASSWORD)
        cid, nonce = server.issue_challenge("alice")
        sig = core.sign_challenge(private_key,
                                  core.build_signed_message(server.server_id, "alice", cid, nonce))
        clock.now += core.CHALLENGE_TTL_SECONDS + 1
        res = server.verify_response("alice", cid, sig)
        record("TC-06", "Answer a challenge after it expired", "Rejected: challenge expired",
               res.reason, not res.ok and "expired" in res.reason)

        # TC-07 integrity: one byte of a valid signature is changed
        cid, nonce = server.issue_challenge("alice")
        sig = bytearray(core.sign_challenge(
            private_key, core.build_signed_message(server.server_id, "alice", cid, nonce)))
        sig[10] ^= 0x01
        res = server.verify_response("alice", cid, bytes(sig))
        record("TC-07", "Tampered signature (one byte flipped)", "Signature rejected",
               res.reason, not res.ok)

        # TC-08 integrity: valid signature, but for a different challenge
        cid_a, nonce_a = server.issue_challenge("alice")
        cid_b, _ = server.issue_challenge("alice")
        sig_a = core.sign_challenge(
            private_key, core.build_signed_message(server.server_id, "alice", cid_a, nonce_a))
        res = server.verify_response("alice", cid_b, sig_a)
        record("TC-08", "Signature of challenge A sent for challenge B", "Signature rejected",
               res.reason, not res.ok)

        # TC-09 invalid input: bad usernames
        bad = ["", "ab", "a b", "x" * 21, "alice';DROP TABLE users;--"]
        outcomes = []
        for name in bad:
            fill(gui, name)
            gui.register()
            outcomes.append(gui.last_status[0])
        users = server.db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        record("TC-09", "Invalid usernames (empty, short, space, long, SQL text)",
               "All rejected with a helpful message, nothing stored",
               f"statuses={outcomes}, users in database={users}",
               outcomes == ["error"] * len(bad) and users == 1)

        # TC-10 invalid input: weak key password
        fill(gui, "bob", "1234")
        gui.register()
        record("TC-10", "Register with a too-short password", "Rejected, no key created",
               gui.last_status[1],
               gui.last_status[0] == "error" and not os.path.exists(gui.key_path("bob")))

        # TC-11 duplicate registration must not replace alice's key
        before = read_file(key_file)
        fill(gui, "alice")
        gui.register()
        record("TC-11", "Register an existing username again", "Rejected, original key kept",
               gui.last_status[1],
               gui.last_status[0] == "error" and read_file(key_file) == before)

        # TC-12 missing key: user without a private key on this device
        fill(gui, "charlie")
        gui.login()
        record("TC-12", "Log in with no private key on the device", "Helpful message, no crash",
               gui.last_status[1],
               gui.last_status[0] == "error" and "Register first" in gui.last_status[1])

        # TC-13 invalid key data: damaged private key file
        fill(gui, "dave")
        gui.register()
        with open(gui.key_path("dave"), "wb") as f:
            f.write(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nnot a key\n")
        fill(gui, "dave")
        gui.login()
        record("TC-13", "Damaged private key file", "Safe error message, no crash",
               gui.last_status[1], gui.last_status[0] == "error")

        # TC-14 randomness: challenges are never repeated
        nonces = {server.issue_challenge("alice")[1] for _ in range(1000)}
        record("TC-14", "1000 challenges are unique and 32 bytes long",
               "1000 different 32-byte nonces",
               f"unique={len(nonces)}, sizes={sorted({len(n) for n in nonces})}",
               len(nonces) == 1000 and all(len(n) == 32 for n in nonces))

        # TC-15 secrets never shown: log, status and database contain no secret
        log = gui.log_text()
        shown = log + "\n".join(statuses)
        db_dump = read_db(db_path, lambda db: "\n".join(db.iterdump()))
        leaks = [s for s in (PASSWORD, "PRIVATE KEY") if s in shown or s in db_dump]
        record("TC-15", "No password or private key on screen or on the server",
               "No secret in the protocol log, status text or database",
               f"log lines checked={log.count(chr(10))}, leaks found={leaks}", not leaks)
    finally:
        try:
            gui.server.close()
        except Exception:
            pass
        shutil.rmtree(work, ignore_errors=True)
        dialog.stop()
        root.destroy()

    print(f"Result: {sum(RESULTS)}/{len(RESULTS)} tests passed")
    return all(RESULTS)


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
