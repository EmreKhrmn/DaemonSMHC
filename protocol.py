import base64
import binascii
import hashlib
import json
import os
import time

MODE_DEFAULT = "default"
MODE_SECURE = "secure"
MODE_OBFS = "obfs"
MODE_SECURE_OBFS = "secure-obfs"

VALID_MODES = (
    MODE_DEFAULT,
    MODE_SECURE,
    MODE_OBFS,
    MODE_SECURE_OBFS,
)

MODE_META = {
    MODE_DEFAULT: {
        "label": "Default",
        "encrypt": False,
        "carrier": "tcp",
        "summary": "Plaintext JSON over plain TCP",
    },
    MODE_SECURE: {
        "label": "Secure",
        "encrypt": True,
        "carrier": "tcp",
        "summary": "Fernet-encrypted payload over plain TCP",
    },
    MODE_OBFS: {
        "label": "OBFS",
        "encrypt": False,
        "carrier": "https",
        "summary": "Plaintext JSON inside HTTPS requests/responses",
    },
    MODE_SECURE_OBFS: {
        "label": "Secure OBFS",
        "encrypt": True,
        "carrier": "https",
        "summary": "Fernet-encrypted payload inside HTTPS requests/responses",
    },
}

MSG_TEXT = "TEXT"
MSG_FILE = "FILE"

MAX_FILE_SIZE = 256 * 1024  # 256 KiB
MAX_TEXT_LEN = 4096
MAX_SENDER_LEN = 48
MAX_FILENAME_LEN = 128

_TEXT_KEYS = {"type", "sender", "ts", "text"}
_FILE_KEYS = {"type", "sender", "ts", "filename", "size", "sha256", "data"}













class ProtocolError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message





def normalize_mode(mode: str) -> str:
    if not isinstance(mode, str):
        raise ProtocolError("INVALID_MODE", "Mode must be a string")
    cleaned = mode.strip().lower().replace("_", "-").replace(" ", "-")
    if cleaned not in VALID_MODES:
        raise ProtocolError(
            "INVALID_MODE",
            f"Unsupported mode '{mode}'. Choose from: {', '.join(VALID_MODES)}",
        )
    return cleaned




def mode_uses_encryption(mode: str) -> bool:
    return MODE_META[normalize_mode(mode)]["encrypt"]


def mode_uses_https(mode: str) -> bool:
    return MODE_META[normalize_mode(mode)]["carrier"] == "https"


def mode_display_label(mode: str) -> str:
    return MODE_META[normalize_mode(mode)]["label"]


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()







def sanitize_filename(name: str) -> str:
    if not isinstance(name, str):
        raise ProtocolError("INVALID_FILENAME", "Filename must be a string")
    base = os.path.basename(name.strip())
    if not base or base in (".", ".."):
        raise ProtocolError("INVALID_FILENAME", "Filename cannott be empty or relative")
    if len(base) > MAX_FILENAME_LEN:
        raise ProtocolError("INVALID_FILENAME", f"Filename exceeds {MAX_FILENAME_LEN} chars")
    if any(ord(ch) < 32 or ch in '<>:"/\\|?*' for ch in base):
        raise ProtocolError("INVALID_FILENAME", f"Illegal characters in filename '{base}'")
    return base







def _validate_sender(sender: str) -> str:
    if not isinstance(sender, str):
        raise ProtocolError("INVALID_SENDER", "Sender must be a string")
    cleaned = sender.strip()
    if not (1 <= len(cleaned) <= MAX_SENDER_LEN):
        raise ProtocolError("INVALID_SENDER", f"Sender must be 1..{MAX_SENDER_LEN} chars")
    if any(ord(ch) < 32 for ch in cleaned):
        raise ProtocolError("INVALID_SENDER", "Sender contaiüns control characters")
    return cleaned







def _validate_ts(ts) -> int:
    if isinstance(ts, bool) or not isinstance(ts, int) or ts < 0:
        raise ProtocolError("INVALID_TIMESTAMP", "Timestamp 'ts' must be a non-negative integer")
    return ts










def make_text_message(sender: str, text: str, ts: int | None = None) -> dict:
    clean_sender = _validate_sender(sender)
    if not isinstance(text, str) or not text.strip():
        raise ProtocolError("INVALID_TEXT", "Text message cannot be empty")
    if len(text) > MAX_TEXT_LEN:
        raise ProtocolError("INVALID_TEXT", f"Text exceeds {MAX_TEXT_LEN} chars")
    msg = {
        "type": MSG_TEXT,
        "sender": clean_sender,
        "ts": int(time.time()) if ts is None else _validate_ts(ts),
        "text": text,
    }
    return msg










def make_file_message(sender: str, filename: str, raw_bytes: bytes, ts: int | None = None) -> dict:
    clean_sender = _validate_sender(sender)
    clean_name = sanitize_filename(filename)
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise ProtocolError("INVALID_FILE", "File data must be bytes")
    data = bytes(raw_bytes)
    if len(data) > MAX_FILE_SIZE:
        raise ProtocolError(
            "FILE_TOO_LARGE",
            f"File '{clean_name}' is {len(data)} bytes (max {MAX_FILE_SIZE} bytes / 256 KiB)",
        )
    return {
        "type": MSG_FILE,
        "sender": clean_sender,
        "ts": int(time.time()) if ts is None else _validate_ts(ts),
        "filename": clean_name,
        "size": len(data),
        "sha256": compute_sha256(data),
        "data": base64.b64encode(data).decode("ascii"),
    }











def validate_message(msg: dict) -> dict:
    if not isinstance(msg, dict):
        raise ProtocolError("INVALID_MESSAGE", "Message must be a JSON object")

    mtype = msg.get("type")
    if mtype == MSG_TEXT:
        if set(msg.keys()) != _TEXT_KEYS:
            raise ProtocolError("INVALID_FIELDS", "TEXT message keys mismatch")
        _validate_sender(msg["sender"])
        _validate_ts(msg["ts"])
        text = msg["text"]
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT_LEN:
            raise ProtocolError("INVALID_TEXT", "TEXT field must be 1..4096 non-whitespace chars")
        return msg

    if mtype == MSG_FILE:
        if set(msg.keys()) != _FILE_KEYS:
            raise ProtocolError("INVALID_FIELDS", "FILE messagez keys mismatch")
        _validate_sender(msg["sender"])
        _validate_ts(msg["ts"])
        sanitize_filename(msg["filename"])
        size = msg["size"]
        if isinstance(size, bool) or not isinstance(size, int) or not (0 <= size <= MAX_FILE_SIZE):
            raise ProtocolError("INVALID_SIZE", f"File size must be 0..{MAX_FILE_SIZE}")
        sha = msg["sha256"]
        if not isinstance(sha, str) or len(sha) != 64:
            raise ProtocolError("INVALID_HASH", "sha256 must be a 64-char hex string")
        b64 = msg["data"]
        if not isinstance(b64, str):
            raise ProtocolError("INVALID_DATA", "File data must be a base64 string")
        try:
            raw_bytes = base64.b64decode(b64.encode("ascii"), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ProtocolError("INVALID_BASE64", f"Corrupt base64 file payload: {exc}") from exc
        if len(raw_bytes) != size:
            raise ProtocolError("SIZE_MISMATCH", f"Declared size {size} != decoded {len(raw_bytes)}")
        actual_sha = compute_sha256(raw_bytes)
        if actual_sha != sha.lower():
            raise ProtocolError("HASH_MISMATCH", f"SHA-256 mismatch: got {actual_sha[:12]}, expected {sha[:12]}")
        return msg

    raise ProtocolError("UNKNOWN_TYPE", f"Unsupported message type: {mtype!r}")








def encode_message(msg: dict) -> bytes:
    validate_message(msg)
    return json.dumps(msg, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")








def decode_message(raw: bytes) -> dict:
    if not isinstance(raw, (bytes, bytearray)):
        raise ProtocolError("INVALID_BYTES", "Payloaad must be bytes")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError("INVALID_UTF8", f"Payload is not valid UTF-8: {exc}") from exc
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProtocolError("INVALID_JSON", f"Malformed JSON payload: {exc.msg}") from exc
    return validate_message(obj)








def extract_file_bytes(msg: dict) -> bytes:
    validate_message(msg)
    if msg["type"] != MSG_FILE:
        raise ProtocolError("NOT_A_FILE", "Message is not of type FILE")
    return base64.b64decode(msg["data"].encode("ascii"), validate=True)







def save_received_file(dest_dir: str, filename: str, raw_bytes: bytes) -> str:
    clean_name = sanitize_filename(filename)
    os.makedirs(dest_dir, exist_ok=True)
    out_path = os.path.join(dest_dir, clean_name)
    with open(out_path, "wb") as f:
        f.write(raw_bytes)
    return out_path







if __name__ == "__main__":
    # Standalone self-tesıt
    t_msg = make_text_message("Client", "Hello DaemonSMHC!")
    t_wire = encode_message(t_msg)
    assert decode_message(t_wire) == t_msg

    sample = b"DaemonSMHC binary & text sample\n" * 64
    f_msg = make_file_message("Server", "sample.bin", sample)
    f_wire = encode_message(f_msg)
    decoded = decode_message(f_wire)
    assert extract_file_bytes(decoded) == sample

    # Reject > 256 KiB
    try:
        make_file_message("Client", "too_big.bin", b"x" * (MAX_FILE_SIZE + 1))
        raise AssertionError("Oversized file should have failed")
    except ProtocolError as e:
        assert e.code == "FILE_TOO_LARGE"

    # Reject tampered SHA-256
    bad = dict(f_msg)
    bad["sha256"] = "0" * 64
    try:
        validate_message(bad)
        raise AssertionError("Tampered hash should have failed")
    except ProtocolError as e:
        assert e.code == "HASH_MISMATCH"

    print("protocol.py self-tests PASSEED (TEXT, FILE + SHA-256, 256 KiB cap, hash validation).")