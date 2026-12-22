"""
Secure Login with RSA Challenge-Response - Desktop UI (tkinter).
Run: python app.py
"""
import os
import time
import tkinter as tk
from tkinter import messagebox

import auth_core as core

# Calm, neutral status colors (required keys: ok, error, warn, info)
COLORS = {
    "ok":    ("#EBF5EE", "#1F5E3B"),
    "error": ("#FCEEEE", "#8C2D2D"),
    "warn":  ("#FBF6E8", "#7A5B14"),
    "info":  ("#F0F2F5", "#2C3E50"),
}


class SecureLoginApp:
    def __init__(self, root, base_dir=None, clock=time.time):
        self.root = root
        self.base_dir = base_dir or os.path.dirname(os.path.abspath(__file__))
        self.keys_dir = os.path.join(self.base_dir, "client_keys")
        os.makedirs(self.keys_dir, exist_ok=True)
        os.makedirs(os.path.join(self.base_dir, "server_data"), exist_ok=True)

        db_path = os.path.join(self.base_dir, "server_data", "users.db")
        self.server = core.AuthServer(db_path, clock=clock)
        self.last_response = None
        self.last_status = ("info", "")
        self._build_ui()

    # ------------------------------------------------------------------ UI

    def _build_ui(self):
        self.root.title("Secure Login - RSA Challenge-Response")
        self.root.geometry("880x540")
        self.root.configure(bg="#F5F6F8")

        # Two-column layout: left controls, right status & protocol log
        left = tk.Frame(self.root, bg="#FFFFFF", width=310, padx=18, pady=18,
                        highlightbackground="#DCDFE4", highlightthickness=1)
        left.pack(side="left", fill="y", padx=(16, 10), pady=16)
        left.pack_propagate(False)

        right = tk.Frame(self.root, bg="#F5F6F8")
        right.pack(side="right", fill="both", expand=True, padx=(0, 16), pady=16)

        # Left panel: title, inputs, and buttons
        tk.Label(left, text="RSA Secure Login", bg="#FFFFFF", fg="#1E242B",
                 font=("Segoe UI", 14, "bold")).pack(anchor="w")
        tk.Label(left, text="Passwordless challenge-response", bg="#FFFFFF", fg="#64748B",
                 font=("Segoe UI", 9)).pack(anchor="w", pady=(2, 16))

        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()

        tk.Label(left, text="Username", bg="#FFFFFF", fg="#334155",
                 font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Entry(left, textvariable=self.username_var, bg="#F8FAFC", fg="#1E242B",
                 relief="solid", bd=1, font=("Segoe UI", 10)).pack(fill="x", pady=(3, 10), ipady=4)

        tk.Label(left, text="Key Password", bg="#FFFFFF", fg="#334155",
                 font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Entry(left, textvariable=self.password_var, show="•", bg="#F8FAFC", fg="#1E242B",
                 relief="solid", bd=1, font=("Segoe UI", 10)).pack(fill="x", pady=(3, 16), ipady=4)

        tk.Button(left, text="1. Register (Create Keys)", command=self.register,
                  bg="#2C3E50", fg="#FFFFFF", relief="flat", pady=7,
                  font=("Segoe UI", 9, "bold")).pack(fill="x", pady=(0, 8))
        tk.Button(left, text="2. Log In (Sign Challenge)", command=self.login,
                  bg="#E2E8F0", fg="#1E242B", relief="flat", pady=7,
                  font=("Segoe UI", 9, "bold")).pack(fill="x", pady=(0, 20))

        tk.Label(left, text="Attack Simulation", bg="#FFFFFF", fg="#64748B",
                 font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(0, 6))
        tk.Button(left, text="Replay Last Login", command=self.replay_last_login,
                  bg="#F8FAFC", fg="#334155", relief="solid", bd=1, pady=5,
                  font=("Segoe UI", 9)).pack(fill="x", pady=(0, 8))
        tk.Button(left, text="Log In with Forged Key", command=self.forged_login,
                  bg="#F8FAFC", fg="#334155", relief="solid", bd=1, pady=5,
                  font=("Segoe UI", 9)).pack(fill="x")

        # Right panel: status banner + read-only protocol log
        self.status = tk.Label(right, anchor="w", justify="left", padx=12, pady=10,
                               wraplength=500, font=("Segoe UI", 10, "bold"))
        self.status.pack(fill="x", pady=(0, 12))
        self.set_status("info", "Ready. Register a user, then log in.")

        tk.Label(right, text="Protocol Log", bg="#F5F6F8", fg="#334155",
                 font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(0, 4))
        self.log_box = tk.Text(right, bg="#1E242B", fg="#E2E8F0", font=("Consolas", 9),
                               relief="flat", padx=10, pady=10, state="disabled", wrap="word")
        self.log_box.pack(fill="both", expand=True)

    # ------------------------------------------------------------- helpers

    def set_status(self, kind, text):
        self.last_status = (kind, text)
        bg, fg = COLORS[kind]
        self.status.configure(text=text, bg=bg, fg=fg)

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

    # ------------------------------------------------------------- actions

    # 1. Validate input -> generate RSA-2048 keys -> send public key -> save encrypted private key (0600)
    def register(self):
        username = self.username_var.get().strip()
        password = self.password_var.get()
        self.password_var.set("")                      # wipe password from UI immediately
        try:
            core.validate_username(username)
            core.validate_new_password(password)
            if self.server.is_registered(username):
                raise core.AuthError(f"The username '{username}' is already registered.")
            if os.path.exists(self.key_path(username)):
                if not messagebox.askyesno(
                        "Replace key?",
                        f"A private key for '{username}' already exists.\nReplace it?"):
                    self.set_status("warn", "Registration cancelled. The existing key was kept.")
                    return

            private_key, public_key = core.generate_key_pair()
            fingerprint = self.server.register(username, core.public_key_to_pem(public_key))

            fd = os.open(self.key_path(username), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(core.private_key_to_pem(private_key, password))

            self.log("CLIENT", f"RSA-2048 key pair created for '{username}'.")
            self.log("SERVER", f"Stored public key only. Fingerprint: {fingerprint}")
            self.set_status("ok", f"User '{username}' registered.\nKey fingerprint: {fingerprint}")
        except core.AuthError as e:
            self.set_status("error", str(e))
        except Exception as e:
            self.set_status("error", f"Registration failed: {type(e).__name__}")

    # 2. Request random challenge -> unlock private key locally -> sign -> verify on server
    def login(self):
        username = self.username_var.get().strip()
        password = self.password_var.get()
        self.password_var.set("")                      # wipe password from UI immediately
        try:
            core.validate_username(username)
            if not password:
                raise core.AuthError("Please enter the password of your private key.")
            if not os.path.exists(self.key_path(username)):
                raise core.AuthError(f"No private key for '{username}' on this device. Register first.")

            challenge_id, nonce = self.server.issue_challenge(username)
            self.log("SERVER", f"Challenge {challenge_id[:8]} issued ({len(nonce)}B, {self.server.ttl}s).")

            with open(self.key_path(username), "rb") as f:
                private_key = core.load_private_key(f.read(), password)
            self.log("CLIENT", "Private key unlocked locally.")

            message = core.build_signed_message(self.server.server_id, username, challenge_id, nonce)
            signature = core.sign_challenge(private_key, message)
            self.log("CLIENT", f"Signed challenge with RSA-PSS ({len(signature)}B).")

            result = self.server.verify_response(username, challenge_id, signature)
            self._show_result(username, result)
            if result.ok:
                self.last_response = (username, challenge_id, signature)
        except core.AuthError as e:
            self.log("CLIENT", f"Login stopped: {e}")
            self.set_status("error", str(e))
        except Exception as e:
            self.set_status("error", f"Login failed: {type(e).__name__}")

    # 3. Replay Attack: re-send the last accepted signature (server must reject)
    def replay_last_login(self):
        if self.last_response is None:
            self.set_status("warn", "Log in successfully first, then try to replay that response.")
            return
        username, challenge_id, signature = self.last_response
        self.log("ATTACKER", f"Replaying response for challenge {challenge_id[:8]}")
        self._show_result(username, self.server.verify_response(username, challenge_id, signature))

    # 4. Forged Key Attack: sign the challenge using a random attacker key (server must reject)
    def forged_login(self):
        username = self.username_var.get().strip()
        try:
            core.validate_username(username)
        except core.AuthError as e:
            self.set_status("error", str(e))
            return
        attacker_key, _ = core.generate_key_pair()
        challenge_id, nonce = self.server.issue_challenge(username)
        message = core.build_signed_message(self.server.server_id, username, challenge_id, nonce)
        signature = core.sign_challenge(attacker_key, message)
        self.log("ATTACKER", f"Signed challenge with fake key as '{username}'")
        self._show_result(username, self.server.verify_response(username, challenge_id, signature))

    def _show_result(self, username, result):
        if result.ok:
            self.log("SERVER", f"ACCESS GRANTED for '{username}'")
            self.set_status("ok", f"Welcome, {username}! {result.reason}")
        else:
            self.log("SERVER", f"ACCESS DENIED: {result.reason}")
            self.set_status("error", f"Access denied. {result.reason}")


if __name__ == "__main__":
    root = tk.Tk()
    app = SecureLoginApp(root)
    root.mainloop()