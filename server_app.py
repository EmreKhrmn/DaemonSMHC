import argparse
import os
import queue
import threading
import time
from tkinter import filedialog

import customtkinter as ctk

from carriers import CarrierError, create_carrier, default_port_for_mode
from crypto_layer import (
    AppCryptoLayer,
    CryptoError,
    DEFAULT_SHARED_KEY,
    WRONG_TEST_KEY,
    format_wire_preview,
)
from protocol import (
    MAX_FILE_SIZE,
    MODE_META,
    MSG_FILE,
    MSG_TEXT,
    ProtocolError,
    VALID_MODES,
    decode_message,
    encode_message,
    extract_file_bytes,
    make_file_message,
    make_text_message,
    mode_display_label,
    mode_uses_encryption,
    mode_uses_https,
    normalize_mode,
    save_received_file,
)

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

MODE_COLORS = {
    "default": "#475569",      # Slate
    "secure": "#0F766E",       # Teal
    "obfs": "#1D4ED8",         # Blue
    "secure-obfs": "#7C3AED",  # Purple
}

















class DaemonSMHCServerApp(ctk.CTk):
    def __init__(self, args):
        super().__init__()
        self.args = args
        self.mode = normalize_mode(args.mode)
        self.running = False
        self.carrier = None
        self.crypto = None
        self._recv_thread = None
        self._stop_event = threading.Event()
        self._ui_queue: queue.Queue = queue.Queue()
        self._log_fp = None

        self.stats = {"sent": 0, "recv": 0, "files": 0, "rejected": 0}

        self.title(f"DaemonSMHC Server — {mode_display_label(self.mode)}")
        self.geometry("760x700")
        self.minsize(680, 620)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._build_ui()
        self._refresh_mode_banner()
        self.after(60, self._drain_ui_queue)

        if args.autostart:
            self.after(150, self.start_server)












    # ----------------------------------------------------
    # UI Layout
    # ------------------------------------------------------------------
    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=3)
        self.grid_rowconfigure(5, weight=2)

        # Top Mode Banner
        self.banner_frame = ctk.CTkFrame(self, corner_radius=8)
        self.banner_frame.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 6))
        self.banner_frame.grid_columnconfigure(0, weight=1)

        self.banner_title = ctk.CTkLabel(
            self.banner_frame,
            text="SERVER",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#FFFFFF",
            anchor="w",
        )
        self.banner_title.grid(row=0, column=0, sticky="w", padx=12, pady=(6, 0))

        self.banner_sub = ctk.CTkLabel(
            self.banner_frame,
            text="",
            font=ctk.CTkFont(size=11),
            text_color="#E2E8F0",
            anchor="w",
        )
        self.banner_sub.grid(row=1, column=0, sticky="w", padx=12, pady=(0, 6))

        self.status_badge = ctk.CTkLabel(
            self.banner_frame,
            text="STOPPED",
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#334155",
            text_color="#F8FAFC",
            corner_radius=6,
            padx=10,
            pady=4,
        )
        self.status_badge.grid(row=0, column=1, rowspan=2, padx=12, pady=8)

        # Controls Row 1: Mode, Host, Port, Name, Start/Stop
        ctrl = ctk.CTkFrame(self, corner_radius=8)
        ctrl.grid(row=1, column=0, sticky="ew", padx=12, pady=4)

        ctk.CTkLabel(ctrl, text="Mode:", font=ctk.CTkFont(size=12, weight="bold")).pack(
            side="left", padx=(10, 4), pady=8
        )
        self.mode_var = ctk.StringVar(value=self.mode)
        self.mode_menu = ctk.CTkOptionMenu(
            ctrl,
            values=list(VALID_MODES),
            variable=self.mode_var,
            width=125,
            command=self._on_mode_change,
        )
        self.mode_menu.pack(side="left", padx=4, pady=8)

        ctk.CTkLabel(ctrl, text="Host:").pack(side="left", padx=(8, 3))
        self.host_entry = ctk.CTkEntry(ctrl, width=105)
        self.host_entry.insert(0, self.args.host)
        self.host_entry.pack(side="left", padx=3)

        ctk.CTkLabel(ctrl, text="Port:").pack(side="left", padx=(8, 3))
        init_port = self.args.port if self.args.port is not None else default_port_for_mode(self.mode)
        self.port_entry = ctk.CTkEntry(ctrl, width=68)
        self.port_entry.insert(0, str(init_port))
        self.port_entry.pack(side="left", padx=3)

        ctk.CTkLabel(ctrl, text="Name:").pack(side="left", padx=(8, 3))
        self.name_entry = ctk.CTkEntry(ctrl, width=85)
        self.name_entry.insert(0, self.args.name)
        self.name_entry.pack(side="left", padx=3)

        self.start_btn = ctk.CTkButton(
            ctrl, text="Start Server", width=110, fg_color="#16A34A", hover_color="#15803D", command=self.toggle_server
        )
        self.start_btn.pack(side="right", padx=10, pady=8)

        # Controls Row 2: Shared Key (for Secure modes) + Wrong Key toggle
        key_row = ctk.CTkFrame(self, corner_radius=8)
        key_row.grid(row=2, column=0, sticky="ew", padx=12, pady=4)

        ctk.CTkLabel(key_row, text="Shared Key:", font=ctk.CTkFont(size=11, weight="bold")).pack(
            side="left", padx=(10, 4), pady=6
        )
        self.key_entry = ctk.CTkEntry(key_row, width=360, font=ctk.CTkFont(family="Consolas", size=11))
        initial_key = WRONG_TEST_KEY if self.args.wrong_key else (self.args.key or DEFAULT_SHARED_KEY)
        self.key_entry.insert(0, initial_key)
        self.key_entry.pack(side="left", padx=4, pady=6, fill="x", expand=True)

        self.wrong_key_var = ctk.BooleanVar(value=bool(self.args.wrong_key))
        self.wrong_key_cb = ctk.CTkCheckBox(
            key_row,
            text="Use Wrong Key",
            variable=self.wrong_key_var,
            command=self._on_wrong_key_toggle,
            width=120,
        )
        self.wrong_key_cb.pack(side="right", padx=10, pady=6)

        # Chat & File Feed
        self.chat_box = ctk.CTkTextbox(self, font=ctk.CTkFont(family="Consolas", size=12), state="disabled")
        self.chat_box.grid(row=3, column=0, sticky="nsew", padx=12, pady=(4, 4))

        # Message Input & Send File Row
        send_row = ctk.CTkFrame(self, corner_radius=8)
        send_row.grid(row=4, column=0, sticky="ew", padx=12, pady=4)

        self.msg_entry = ctk.CTkEntry(send_row, placeholder_text="Type a text message to send to client...")
        self.msg_entry.pack(side="left", fill="x", expand=True, padx=(10, 6), pady=8)
        self.msg_entry.bind("<Return>", lambda _e: self.send_text_message())

        self.send_text_btn = ctk.CTkButton(send_row, text="Send Text", width=95, command=self.send_text_message)
        self.send_text_btn.pack(side="left", padx=4, pady=8)

        self.send_file_btn = ctk.CTkButton(
            send_row,
            text="Send File (<=256KiB)",
            width=145,
            fg_color="#0284C7",
            hover_color="#0369A1",
            command=self.send_file_dialog,
        )
        self.send_file_btn.pack(side="left", padx=(4, 10), pady=8)

        # Live Wire / Carrier Log
        log_frame = ctk.CTkFrame(self, corner_radius=8)
        log_frame.grid(row=5, column=0, sticky="nsew", padx=12, pady=(4, 6))
        log_frame.grid_columnconfigure(0, weight=1)
        log_frame.grid_rowconfigure(1, weight=1)

        log_hdr = ctk.CTkFrame(log_frame, fg_color="transparent")
        log_hdr.grid(row=0, column=0, sticky="ew", padx=8, pady=(4, 2))
        ctk.CTkLabel(
            log_hdr, text="Wire / Carrier & Crypto Log", font=ctk.CTkFont(size=11, weight="bold")
        ).pack(side="left")
        ctk.CTkButton(log_hdr, text="Clear Log", width=70, height=22, command=self._clear_log).pack(side="right")

        self.log_box = ctk.CTkTextbox(log_frame, font=ctk.CTkFont(family="Consolas", size=11), state="disabled")
        self.log_box.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 6))

        # Bottom Stats Bar
        self.stats_label = ctk.CTkLabel(
            self,
            text="Sent: 0 | Recv: 0 | Files: 0 | Rejected: 0",
            font=ctk.CTkFont(family="Consolas", size=11),
            anchor="w",
        )
        self.stats_label.grid(row=6, column=0, sticky="ew", padx=16, pady=(0, 8))

















    # -----------------------------------------
    # Mode & UI Helpers
    # -------------------------------------------------
    def _on_mode_change(self, new_mode: str):
        self.mode = normalize_mode(new_mode)
        self.port_entry.delete(0, "end")
        self.port_entry.insert(0, str(default_port_for_mode(self.mode)))
        self._refresh_mode_banner()










    def _on_wrong_key_toggle(self):
        self.key_entry.delete(0, "end")
        self.key_entry.insert(0, WRONG_TEST_KEY if self.wrong_key_var.get() else DEFAULT_SHARED_KEY)










    def _refresh_mode_banner(self):
        meta = MODE_META[self.mode]
        color = MODE_COLORS.get(self.mode, "#334155")
        self.banner_frame.configure(fg_color=color)
        enc_txt = "App Encryption: FERNET (ON)" if meta["encrypt"] else "App Encryption: NONE"
        car_txt = "Carrier: HTTPS (/api/obfs, TLS)" if meta["carrier"] == "https" else "Carrier: Plain TCP (4B Length Prefix)"
        self.banner_title.configure(text=f"DaemonSMHC SERVER  |  MODE: {meta['label'].upper()}")
        self.banner_sub.configure(text=f"{enc_txt}   |   {car_txt}")
        self.title(f"DaemonSMHC Server — {meta['label']}")









    def _set_controls_locked(self, locked: bool):
        state = "disabled" if locked else "normal"
        self.mode_menu.configure(state=state)
        self.host_entry.configure(state=state)
        self.port_entry.configure(state=state)
        self.key_entry.configure(state=state)
        self.wrong_key_cb.configure(state=state)








    def _post_chat(self, line: str):
        self._ui_queue.put(("chat", line))







    def _post_log(self, line: str):
        stamp = time.strftime("%H:%M:%S")
        full = f"[{stamp}] {line}"
        if self._log_fp:
            try:
                self._log_fp.write(full + "\n")
                self._log_fp.flush()
            except OSError:
                pass
        self._ui_queue.put(("log", full))






    def _post_stats(self):
        self._ui_queue.put(("stats", None))









    def _drain_ui_queue(self):
        try:
            while True:
                kind, payload = self._ui_queue.get_nowait()
                if kind == "chat":
                    self.chat_box.configure(state="normal")
                    self.chat_box.insert("end", payload + "\n")
                    self.chat_box.see("end")
                    self.chat_box.configure(state="disabled")
                elif kind == "log":
                    self.log_box.configure(state="normal")
                    self.log_box.insert("end", payload + "\n")
                    self.log_box.see("end")
                    self.log_box.configure(state="disabled")
                elif kind == "stats":
                    self.stats_label.configure(
                        text=(
                            f"Sent: {self.stats['sent']} | Recv: {self.stats['recv']} | "
                            f"Files: {self.stats['files']} | Rejected: {self.stats['rejected']}"
                        )
                    )
        except queue.Empty:
            pass
        if self.winfo_exists():
            self.after(60, self._drain_ui_queue)

    def _clear_log(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")










    # -----------------------------------------------------
    # Lifecycle
    # -----------------------------------------------------------
    def toggle_server(self):
        if self.running:
            self.stop_server()
        else:
            self.start_server()








    def start_server(self):
        if self.running:
            return
        self.mode = normalize_mode(self.mode_var.get())
        host = self.host_entry.get().strip() or "127.0.0.1"
        try:
            port = int(self.port_entry.get().strip())
        except ValueError:
            self._post_chat("[ERROR] Port must be an integer.")
            return

        use_enc = mode_uses_encryption(self.mode)
        key_str = self.key_entry.get().strip() or DEFAULT_SHARED_KEY
        try:
            self.crypto = AppCryptoLayer(enabled=use_enc, key=key_str if use_enc else None)
        except CryptoError as exc:
            self._post_chat(f"[CRYPTO ERROR] {exc}")
            return

        log_path = self.args.log_file or os.path.join("logs", f"server_{self.mode}.log")
        os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
        self._log_fp = open(log_path, "a", encoding="utf-8")

        try:
            self.carrier = create_carrier(
                role="server",
                mode=self.mode,
                host=host,
                port=port,
                cert_path=self.args.cert,
                key_path=self.args.cert_key,
                on_log=self._post_log,
            )
            self.carrier.start()
        except Exception as exc:
            self._post_chat(f"[START ERROR] {exc}")
            self._close_log_file()
            return

        self.running = True
        self._stop_event.clear()
        self._refresh_mode_banner()
        self._set_controls_locked(True)
        self.start_btn.configure(text="Stop Server", fg_color="#DC2626", hover_color="#B91C1C")
        self.status_badge.configure(text="LISTENING", fg_color="#15803D")

        self._post_log(
            f"[SRV] Mode={mode_display_label(self.mode)} | Encrypt={use_enc} "
            f"(key_fp={self.crypto.key_fingerprint()}) | Carrier={self.carrier.carrier_name}"
        )
        self._post_chat(
            f"=== Server listening ({mode_display_label(self.mode)}) on "
            f"{'https://' if mode_uses_https(self.mode) else 'tcp://'}{host}:{port} ==="
        )

        self._recv_thread = threading.Thread(target=self._recv_loop, daemon=True)
        self._recv_thread.start()








    def stop_server(self):
        if not self.running:
            return
        self.running = False
        self._stop_event.set()
        if self.carrier is not None:
            self.carrier.close()
            self.carrier = None
        self._set_controls_locked(False)
        self.start_btn.configure(text="Start Server", fg_color="#16A34A", hover_color="#15803D")
        self.status_badge.configure(text="STOPPED", fg_color="#334155")
        self._post_chat("=== Server stopped ===")
        self._close_log_file()







    def _close_log_file(self):
        if self._log_fp:
            try:
                self._log_fp.close()
            except OSError:
                pass
            self._log_fp = None






    # ------------------------------------------------------------------
    # Unified Send / Receive Pipeline (Mode Independent)
    # ----------------------------------------------------------
    def _send_envelope(self, msg: dict, summary: str):
        if not self.running or self.carrier is None or self.crypto is None:
            self._post_chat("[WARN] Start the server first.")
            return

        def _worker():
            try:
                plain_bytes = encode_message(msg)
                wire_bytes = self.crypto.protect(plain_bytes)
                if self.crypto.enabled:
                    self._post_log(
                        f"[CRYPTO] Encrypted {len(plain_bytes)}B JSON -> {format_wire_preview(wire_bytes)}"
                    )
                self.carrier.send_frame(wire_bytes)
                self.stats["sent"] += 1
                if msg["type"] == MSG_FILE:
                    self.stats["files"] += 1
                self._post_stats()
                self._post_chat(summary)
            except (ProtocolError, CryptoError, CarrierError) as exc:
                self._post_log(f"[SEND ERROR] {exc}")
                self._post_chat(f"[SEND FAILED] {exc}")

        threading.Thread(target=_worker, daemon=True).start()










    def send_text_message(self):
        text = self.msg_entry.get().strip()
        if not text:
            return
        sender = self.name_entry.get().strip() or "Server"
        try:
            msg = make_text_message(sender, text)
        except ProtocolError as exc:
            self._post_chat(f"[INVALID] {exc}")
            return
        self.msg_entry.delete(0, "end")
        self._send_envelope(msg, f"[YOU -> Client] {sender}: {text}")











    def send_file_dialog(self):
        if not self.running:
            self._post_chat("[WARN] Start the server first.")
            return
        path = filedialog.askopenfilename(title="Select a file to send (max 256 KiB)")
        if not path:
            return
        try:
            raw = open(path, "rb").read()
        except OSError as exc:
            self._post_chat(f"[FILE ERROR] Could not read file: {exc}")
            return
        filename = os.path.basename(path)
        sender = self.name_entry.get().strip() or "Server"
        try:
            msg = make_file_message(sender, filename, raw)
        except ProtocolError as exc:
            self._post_chat(f"[FILE REJECTED] {exc}")
            return
        self._send_envelope(
            msg,
            f"[YOU -> Client] FILE '{filename}' ({msg['size']} B, sha256={msg['sha256'][:16]}...)",
        )










    def _recv_loop(self):
        while not self._stop_event.is_set() and self.carrier is not None:
            wire_bytes = self.carrier.recv_frame(timeout=0.3)
            if wire_bytes is None:
                continue

            # 1. Optional decryption
            try:
                plain_bytes = self.crypto.unprotect(wire_bytes)
                if self.crypto.enabled:
                    self._post_log(
                        f"[CRYPTO] Decrypted {len(wire_bytes)}B ciphertext -> {len(plain_bytes)}B JSON OK"
                    )
            except CryptoError as exc:
                self.stats["rejected"] += 1
                self._post_stats()
                self._post_log(f"[CRYPTO REJECT] {exc} (wire={format_wire_preview(wire_bytes, 48)})")
                self._post_chat(
                    "[DECRYPT REJECTED] Incoming payload failed Fernet verification "
                    "(wrong key or tampered data — NOT displayed)."
                )
                continue

            # 2. Protocol JSON & SHA-256 validation
            try:
                msg = decode_message(plain_bytes)
            except ProtocolError as exc:
                self.stats["rejected"] += 1
                self._post_stats()
                self._post_log(f"[PROTOCOL REJECT] {exc}")
                self._post_chat(f"[PROTOCOL REJECTED] {exc}")
                continue

            self.stats["recv"] += 1
            if msg["type"] == MSG_TEXT:
                self._post_stats()
                self._post_chat(f"[Client -> YOU] {msg['sender']}: {msg['text']}")
            elif msg["type"] == MSG_FILE:
                raw_file = extract_file_bytes(msg)
                save_dir = os.path.join(self.args.save_dir, self.mode)
                saved_path = save_received_file(save_dir, msg["filename"], raw_file)
                self.stats["files"] += 1
                self._post_stats()
                self._post_log(
                    f"[FILE OK] Saved '{saved_path}' ({msg['size']}B, sha256={msg['sha256']} MATCH)"
                )
                self._post_chat(
                    f"[Client -> YOU] FILE '{msg['filename']}' ({msg['size']} B) "
                    f"SHA-256 VERIFIED ({msg['sha256'][:16]}...) -> saved to {saved_path}"
                )


    def _on_close(self):
        self.stop_server()
        self.destroy()






def parse_args():
    p = argparse.ArgumentParser(description="DaemonSMHC Server (Project 4B)")
    p.add_argument("--mode", default="default", choices=VALID_MODES, help="Operating mode")
    p.add_argument("--host", default="127.0.0.1", help="Bind IP address")
    p.add_argument("--port", type=int, default=None, help="Bind port (default 5400 TCP / 5443 HTTPS)")
    p.add_argument("--name", default="Server", help="Display sender name")
    p.add_argument("--key", default=None, help="Shared Fernet key (defaults to built-in fixed key)")
    p.add_argument("--wrong-key", action="store_true", help="Start with an intentionally wrong key for testing")
    p.add_argument("--cert", default="certs/server.crt", help="TLS certificate path for HTTPS modes")
    p.add_argument("--cert-key", default="certs/server.key", help="TLS private key path for HTTPS modes")
    p.add_argument("--save-dir", default="received/server", help="Directory for received files")
    p.add_argument("--log-file", default=None, help="Optional custom log file path")
    p.add_argument("--autostart", action="store_true", help="Start listening immediately on launch")
    return p.parse_args()





if __name__ == "__main__":
    app = DaemonSMHCServerApp(parse_args())
    app.mainloop()