import os
import time

from carriers import create_carrier
from crypto_layer import (
    AppCryptoLayer,
    CryptoError,
    DEFAULT_SHARED_KEY,
    WRONG_TEST_KEY,
    format_wire_preview,
)
from protocol import (
    MODE_OBFS,
    MODE_SECURE,
    MODE_SECURE_OBFS,
    MSG_FILE,
    MSG_TEXT,
    VALID_MODES,
    compute_sha256,
    decode_message,
    encode_message,
    extract_file_bytes,
    make_file_message,
    make_text_message,
    mode_display_label,
    mode_uses_encryption,
    mode_uses_https,
    save_received_file,
)








class TestLogger:
    def __init__(self, log_path: str):
        os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
        self.log_path = log_path
        self._fp = open(log_path, "w", encoding="utf-8")
        self.lines: list[str] = []




    def log(self, tag: str, msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] [{tag}] {msg}"
        self.lines.append(line)
        print(line)
        self._fp.write(line + "\n")
        self._fp.flush()




    def write_banner(self, text: str) -> None:
        print(text)
        self._fp.write(text + "\n")
        self._fp.flush()



    def close(self) -> None:
        self._fp.close()











def ensure_sample_files() -> tuple[str, bytes, str, bytes]:
    """Create reproducible text + binary sample files (< 256 KiB) in samples/"""
    os.makedirs("samples", exist_ok=True)

    txt_path = os.path.join("samples", "client_note.txt")
    txt_bytes = (
        "DaemonSMHC Project 4B verification file.\n"
        "Testing bidirectional text & file transfer across Default, Secuıre, OBFS, and Secure OBFS.\n"
        "Line 3: Unicode check -> Adana / Turkiye 2026.\n"
    ).encode("utf-8")
    with open(txt_path, "wb") as f:
        f.write(txt_bytes)

    bin_path = os.path.join("samples", "server_blob.bin")
    # Deterministic 48 KiB binary file (well inside 256 KiB limit, large enough to verify full framing, atleast thats what I'm hoping for)
    bin_bytes = bytes((i * 37 + 13) % 256 for i in range(48 * 1024))
    with open(bin_path, "wb") as f:
        f.write(bin_bytes)

    return txt_path, txt_bytes, bin_path, bin_bytes














def verify_mode(
    mode: str,
    port: int,
    txt_path: str,
    txt_bytes: bytes,
    bin_path: str,
    bin_bytes: bytes,
    logger: TestLogger,
) -> None:
    label = mode_display_label(mode)
    use_enc = mode_uses_encryption(mode)
    use_https = mode_uses_https(mode)
    logger.log("MODE", f"=== Testing Mode: {label} ({mode}) | encrypt={use_enc} | https={use_https} | port={port} ===")

    srv_logs: list[str] = []
    cli_logs: list[str] = []






    def srv_log(m: str):
        srv_logs.append(m)
        logger.log("SRV-CARRIER", m)



    def cli_log(m: str):
        cli_logs.append(m)
        logger.log("CLI-CARRIER", m)





    srv_crypto = AppCryptoLayer(enabled=use_enc, key=DEFAULT_SHARED_KEY if use_enc else None)
    cli_crypto = AppCryptoLayer(enabled=use_enc, key=DEFAULT_SHARED_KEY if use_enc else None)




    srv = create_carrier("server", mode, host="127.0.0.1", port=port, on_log=srv_log)
    cli = create_carrier("client", mode, host="127.0.0.1", port=port, on_log=cli_log)




    try:
        srv.start()
        time.sleep(0.15)
        cli.start()










        # 1. Client -> Server TEXT
        c_secret = f"Hello Server in {label} mode!"
        c_msg = make_text_message("Client", c_secret)
        c_wire = cli_crypto.protect(encode_message(c_msg))

        if use_enc:
            assert c_wire.startswith(b"gAAAAA"), "Expected Fernet ciphertext token"
            assert c_secret.encode("utf-8") not in c_wire, "Plaintext leaked into encrypted wire payload!"
            logger.log("VERIFY", f"App-layer encryption confirmed on wire: {format_wire_preview(c_wire, 60)}")
        else:
            assert c_secret.encode("utf-8") in c_wire, "Expected plaintext JSON on non-Secure mode"
            logger.log("VERIFY", f"No app-layer encryption confirmed on wire: {format_wire_preview(c_wire, 60)}")

        cli.send_frame(c_wire)
        got_wire = srv.recv_frame(timeout=4.0)
        assert got_wire is not None, f"Server did not receive Client TEXT in {mode}"
        got_msg = decode_message(srv_crypto.unprotect(got_wire))
        assert got_msg["type"] == MSG_TEXT and got_msg["text"] == c_secret
        logger.log("VERIFY", f"Server received TEXT: '{got_msg['text']}'")











        # 2. Server -> Client TEXT
        s_reply = f"Hello Client back from Server ({label})!"
        s_msg = make_text_message("Server", s_reply)
        s_wire = srv_crypto.protect(encode_message(s_msg))
        srv.send_frame(s_wire)

        got_wire = cli.recv_frame(timeout=4.0)
        assert got_wire is not None, f"Client did not receive Server TEXT in {mode}"
        got_msg = decode_message(cli_crypto.unprotect(got_wire))
        assert got_msg["type"] == MSG_TEXT and got_msg["text"] == s_reply
        logger.log("VERIFY", f"Client received TEXT: '{got_msg['text']}'")










        # 3. Client -> Server FILE
        c_file_msg = make_file_message("Client", os.path.basename(txt_path), txt_bytes)
        c_file_wire = cli_crypto.protect(encode_message(c_file_msg))
        if use_enc:
            assert b"client_note.txt" not in c_file_wire, "Filename leaked into encrypted wire payload!"
        cli.send_frame(c_file_wire)

        got_wire = srv.recv_frame(timeout=5.0)
        assert got_wire is not None, f"Server did not receive Client FILE in {mode}"
        got_file = decode_message(srv_crypto.unprotect(got_wire))
        assert got_file["type"] == MSG_FILE and got_file["filename"] == "client_note.txt"
        recv_txt_bytes = extract_file_bytes(got_file)
        saved_srv = save_received_file(os.path.join("received", f"test_{mode}", "server"), got_file["filename"], recv_txt_bytes)
        disk_srv = open(saved_srv, "rb").read()
        assert disk_srv == txt_bytes, "Server received file bytes do not match original!"
        assert compute_sha256(disk_srv) == compute_sha256(txt_bytes)
        logger.log(
            "VERIFY",
            f"Client->Server FILE matched byte-for-byte: '{saved_srv}' "
            f"({len(disk_srv)}B, sha256={compute_sha256(disk_srv)[:16]}...)",
        )










        # 4. Server -> Client FILE (server_blob.bin, 48 KiB binary)
        s_file_msg = make_file_message("Server", os.path.basename(bin_path), bin_bytes)
        s_file_wire = srv_crypto.protect(encode_message(s_file_msg))
        srv.send_frame(s_file_wire)

        got_wire = cli.recv_frame(timeout=6.0)
        assert got_wire is not None, f"Client did not receive Server FILE in {mode}"
        got_file = decode_message(cli_crypto.unprotect(got_wire))
        assert got_file["type"] == MSG_FILE and got_file["filename"] == "server_blob.bin"
        recv_bin_bytes = extract_file_bytes(got_file)
        saved_cli = save_received_file(os.path.join("received", f"test_{mode}", "client"), got_file["filename"], recv_bin_bytes)
        disk_cli = open(saved_cli, "rb").read()
        assert disk_cli == bin_bytes, "Client received binary file bytes do not match original!"
        assert compute_sha256(disk_cli) == compute_sha256(bin_bytes)
        logger.log(
            "VERIFY",
            f"Server->Client FILE matched byte-for-byte: '{saved_cli}' "
            f"({len(disk_cli)}B, sha256={compute_sha256(disk_cli)[:16]}...)",
        )









        # 5. HTTPS carrier verification for OBFS modes
        if use_https:
            joined = "\n".join(srv_logs + cli_logs)
            assert "POST /api/obfs" in joined and "TLS" in joined, "Missing HTTPS POST / TLS evidence!"
            logger.log("VERIFY", "HTTPS OBFS carrier confirmed (TLS + POST/GET /api/obfs request/response bodies).")

        logger.log("PASS", f"Mode {label} ({mode}) PASSED all bidirectional text, file, and carrier checks.")
    finally:
        cli.close()
        srv.close()















def verify_wrong_key_rejection(mode: str, port: int, logger: TestLogger) -> None:
    label = mode_display_label(mode)
    logger.log("WRONG-KEY", f"=== Testing Wrong-Key Rejection in {label} ({mode}) | port={port} ===")

    srv_crypto = AppCryptoLayer(enabled=True, key=DEFAULT_SHARED_KEY)
    wrong_cli_crypto = AppCryptoLayer(enabled=True, key=WRONG_TEST_KEY)

    srv = create_carrier("server", mode, host="127.0.0.1", port=port, on_log=lambda m: logger.log("SRV-CARRIER", m))
    cli = create_carrier("client", mode, host="127.0.0.1", port=port, on_log=lambda m: logger.log("CLI-CARRIER", m))

    try:
        srv.start()
        time.sleep(0.15)
        cli.start()

        msg = make_text_message("Client", "Must never be diüsplayed with wrong key")
        wire = wrong_cli_crypto.protect(encode_message(msg))
        cli.send_frame(wire)

        got_wire = srv.recv_frame(timeout=4.0)
        assert got_wire is not None, "Server did not receive wrong-key ciphertext"

        try:
            srv_crypto.unprotect(got_wire)
            raise AssertionError("Server accepted ciphertext encrypted with a wrong key!")
        except CryptoError as exc:
            assert exc.code == "WRONG_KEY_OR_CORRUPT"
            logger.log("PASS", f"Wrong-key rejection PASSED in {label}: {exc}")
    finally:
        cli.close()
        srv.close()
















def main():
    logger = TestLogger(os.path.join("evidence", "test_all_modes.log"))
    logger.write_banner(f"DaemonSMHC Automated Verification Run - {time.strftime('%Y-%m-%d %H:%M:%S')}")
    logger.write_banner("=" * 74)

    try:
        txt_path, txt_bytes, bin_path, bin_bytes = ensure_sample_files()
        logger.log(
            "SETUP",
            f"Sample files ready: {txt_path} ({len(txt_bytes)}B) & {bin_path} ({len(bin_bytes)}B)",
        )

        ports = {
            "default": 16400,
            "secure": 16401,
            "obfs": 16443,
            "secure-obfs": 16444,
        }
        for mode in VALID_MODES:
            verify_mode(mode, ports[mode], txt_path, txt_bytes, bin_path, bin_bytes, logger)

        verify_wrong_key_rejection(MODE_SECURE, 16402, logger)
        verify_wrong_key_rejection(MODE_SECURE_OBFS, 16445, logger)

        logger.log("SUMMARY", "=" * 68)
        logger.log("SUMMARY", "ALL 4 MODES + WRONG-KEY REJECTION PASSED")
        logger.log("SUMMARY", "Modes verified: Default, Secure, OBFS, Secure OBFS")
        logger.log("SUMMARY", f"Saved full evidence log: {logger.log_path}")
        logger.log("SUMMARY", "=" * 68)
    finally:
        logger.close()










if __name__ == "__main__":
    main()