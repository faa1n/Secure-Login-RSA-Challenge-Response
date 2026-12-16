"""
Secure Login with RSA Challenge-Response - desktop application (tkinter).

One window simulates both sides of the protocol on the local machine:
  * the CLIENT (user device) keeps the password-protected private key in client_keys/
  * the SERVER keeps only usernames and public keys in server_data/users.db
The protocol log shows every step, but never a password or a private key.

Run:  python3 app.py
"""
import os
import time
import tkinter as tk
from tkinter import messagebox

import auth_core as core

COLORS = {"ok": ("#E7F6EC", "#1E7B46"), "error": ("#FDECEA", "#B03A2E"),
          "warn": ("#FFF6E0", "#8A5A00"), "info": ("#EEF2F7", "#1F3A5F")}


class SecureLoginApp:
    def __init__(self, root, base_dir=None, clock=time.time):
        self.root = root
        self.base_dir = base_dir or os.path.dirname(os.path.abspath(__file__))
        self.keys_dir = os.path.join(self.base_dir, "client_keys")
        os.makedirs(self.keys_dir, exist_ok=True)
        os.makedirs(os.path.join(self.base_dir, "server_data"), exist_ok=True)
        self.server = core.AuthServer(os.path.join(self.base_dir, "server_data", "users.db"),
                                      clock=clock)
        self.last_response = None      # kept only for the replay-attack demonstration
        self.last_status = ("info", "")
        self._build_ui()

    # ------------------------------------------------------------------ UI

    def _build_ui(self):
        self.root.title("Secure Login - RSA Challenge-Response")
        self.root.geometry("860x640")
        self.root.configure(bg="white")

        tk.Label(self.root, text="Secure Login with RSA Challenge-Response", bg="white",
                 fg="#1F3A5F", font=("Helvetica", 18, "bold")).pack(pady=(14, 0))
        tk.Label(self.root, bg="white", fg="#5B6675", font=("Helvetica", 11),
                 text="No password is sent to the server: you prove who you are by signing "
                      "a random challenge with your private key.").pack(pady=(2, 10))

        form = tk.LabelFrame(self.root, text=" User (client device) ", bg="white",
                             fg="#1F3A5F", font=("Helvetica", 12, "bold"), padx=12, pady=8)
        form.pack(fill="x", padx=16)
        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()
        entry_style = dict(width=28, bg="white", fg="#1F2937", insertbackground="#1F2937",
                           relief="flat", highlightthickness=1,
                           highlightbackground="#C9D1DC", highlightcolor="#1F3A5F")
        button_style = dict(width=26, highlightbackground="white")

        tk.Label(form, text="Username:", bg="white", fg="#1F2937").grid(row=0, column=0,
                                                                         sticky="w", pady=3)
        tk.Entry(form, textvariable=self.username_var,
                 **entry_style).grid(row=0, column=1, sticky="w", padx=8)
        tk.Label(form, text="Key password:", bg="white", fg="#1F2937").grid(row=1, column=0,
                                                                             sticky="w", pady=3)
        tk.Entry(form, textvariable=self.password_var, show="•",
                 **entry_style).grid(row=1, column=1, sticky="w", padx=8)
        tk.Button(form, text="1. Register (create RSA keys)", command=self.register,
                  **button_style).grid(row=0, column=2, padx=8)
        tk.Button(form, text="2. Log in (sign challenge)", command=self.login,
                  **button_style).grid(row=1, column=2, padx=8)

        attacks = tk.LabelFrame(self.root, text=" Security tests (attacker) ", bg="white",
                                fg="#B03A2E", font=("Helvetica", 12, "bold"), padx=12, pady=6)
        attacks.pack(fill="x", padx=16, pady=(8, 0))
        tk.Button(attacks, text="Replay last login response", command=self.replay_last_login,
                  **button_style).pack(side="left", padx=4)
        tk.Button(attacks, text="Log in with a forged key", command=self.forged_login,
                  **button_style).pack(side="left", padx=4)

        self.status = tk.Label(self.root, text="Ready. Register a user, then log in.",
                               anchor="w", justify="left", font=("Helvetica", 12, "bold"),
                               padx=10, pady=8, wraplength=800)
        self.status.pack(fill="x", padx=16, pady=10)
        self._paint_status("info")

        tk.Label(self.root, text="Protocol log", bg="white", fg="#1F3A5F",
                 font=("Helvetica", 12, "bold")).pack(anchor="w", padx=16)
        self.log_box = tk.Text(self.root, height=12, bg="#1E2430", fg="#D8DEE9",
                               font=("Menlo", 10), relief="flat", padx=8, pady=6,
                               state="disabled", wrap="word")
        self.log_box.pack(fill="both", expand=True, padx=16, pady=(4, 14))

    def _paint_status(self, kind):
        bg, fg = COLORS[kind]
        self.status.configure(bg=bg, fg=fg)

    def set_status(self, kind, text):
        self.last_status = (kind, text)
        self.status.configure(text=text)
        self._paint_status(kind)

    def log(self, side, text):
        line = f"{time.strftime('%H:%M:%S')}  {side:<8} {text}\n"
        self.log_box.configure(state="normal")
        self.log_box.insert("end", line)
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def log_text(self):
        return self.log_box.get("1.0", "end")

    def key_path(self, username):
        return os.path.join(self.keys_dir, f"{username}_private.pem")

    # ------------------------------------------------------------ actions

    def register(self):
        username = self.username_var.get().strip().lower()
        password = self.password_var.get()
        self.password_var.set("")                      # never keep the password on screen
        try:
            core.validate_username(username)
            core.validate_new_password(password)
            if self.server.is_registered(username):
                raise core.AuthError(f"The username '{username}' is already registered.")
            if os.path.exists(self.key_path(username)):
                if not messagebox.askyesno(
                        "Replace key?",
                        f"A private key for '{username}' already exists on this device.\n"
                        "Replace it with a new key pair?"):
                    self.set_status("warn", "Registration cancelled. The existing key was kept.")
                    return

            private_key, public_key = core.generate_key_pair()
            public_pem = core.public_key_to_pem(public_key)
            fd = os.open(self.key_path(username), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(core.private_key_to_pem(private_key, password))
            os.chmod(self.key_path(username), 0o600)      # also for a replaced key file
            fingerprint = self.server.register(username, public_pem)

            self.log("CLIENT", f"RSA-2048 key pair created for '{username}'.")
            self.log("CLIENT", f"Private key saved encrypted (PKCS#8): "
                               f"client_keys/{username}_private.pem")
            self.log("SERVER", f"Stored public key only. SHA-256 fingerprint {fingerprint}")
            self.set_status("ok", f"User '{username}' registered.\n"
                                  f"Key fingerprint: {fingerprint}")
        except core.AuthError as e:
            self.set_status("error", str(e))
        except Exception as e:
            self.set_status("error", f"Registration failed: {type(e).__name__}")

    def login(self):
        username = self.username_var.get().strip().lower()
        password = self.password_var.get()
        self.password_var.set("")
        try:
            core.validate_username(username)
            if not password:
                raise core.AuthError("Please enter the password of your private key.")
            if not os.path.exists(self.key_path(username)):
                raise core.AuthError(f"No private key for '{username}' on this device. "
                                     "Register first.")

            challenge_id, nonce = self.server.issue_challenge(username)
            self.log("SERVER", f"Challenge {challenge_id[:8]} issued: nonce = "
                               f"{nonce.hex()[:24]}... ({len(nonce)} bytes, valid "
                               f"{self.server.ttl} s, single use)")

            with open(self.key_path(username), "rb") as f:
                private_key = core.load_private_key(f.read(), password)
            self.log("CLIENT", "Private key unlocked locally (password never leaves the device).")

            message = core.build_signed_message(self.server.server_id, username,
                                                challenge_id, nonce)
            signature = core.sign_challenge(private_key, message)
            self.log("CLIENT", f"Signed challenge with RSA-PSS/SHA-256: "
                               f"{signature.hex()[:24]}... ({len(signature)} bytes)")

            result = self.server.verify_response(username, challenge_id, signature)
            self._show_result(username, result)
            if result.ok:
                self.last_response = (username, challenge_id, signature)
        except core.AuthError as e:
            self.log("CLIENT", "Login stopped: " + str(e))
            self.set_status("error", str(e))
        except Exception as e:
            self.set_status("error", f"Login failed: {type(e).__name__}")

    def replay_last_login(self):
        if self.last_response is None:
            self.set_status("warn", "Log in successfully first, then try to replay that response.")
            return
        username, challenge_id, signature = self.last_response
        self.log("ATTACKER", f"Re-sending the captured response for challenge {challenge_id[:8]}")
        self._show_result(username, self.server.verify_response(username, challenge_id, signature))

    def forged_login(self):
        username = self.username_var.get().strip().lower()
        try:
            core.validate_username(username)
        except core.AuthError as e:
            self.set_status("error", str(e))
            return
        attacker_key, _ = core.generate_key_pair()
        challenge_id, nonce = self.server.issue_challenge(username)
        self.log("SERVER", f"Challenge {challenge_id[:8]} issued: nonce = {nonce.hex()[:24]}...")
        message = core.build_signed_message(self.server.server_id, username, challenge_id, nonce)
        signature = core.sign_challenge(attacker_key, message)
        self.log("ATTACKER", f"Signed the challenge with the attacker's own key "
                             f"(pretending to be '{username}')")
        self._show_result(username, self.server.verify_response(username, challenge_id, signature))

    def _show_result(self, username, result):
        if result.ok:
            self.log("SERVER", f"Signature valid -> ACCESS GRANTED for '{username}'")
            self.set_status("ok", f"Welcome, {username}! {result.reason}")
        else:
            self.log("SERVER", f"ACCESS DENIED: {result.reason}")
            self.set_status("error", f"Access denied. {result.reason}")


if __name__ == "__main__":
    root = tk.Tk()
    app = SecureLoginApp(root)
    root.mainloop()
