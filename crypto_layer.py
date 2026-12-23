import hashlib
from cryptography.fernet import Fernet, InvalidToken

# Fixed shared symmetric Fernet key
# Both client and server use this key by default in secure and secure-obfs modes,
# or a user-supplied key via --key / GUI input 


#---------------------------------------------------

DEFAULT_SHARED_KEY = "RGFlbW9uU01IQy1DRU40MzctNEItU2hhcmVkS2V5MzI="
WRONG_TEST_KEY = "RGFlbW9uU01IQy1XUk9ORy1LRVktRk9SLVRFU1RJTkc="

#------------------------------------------------------------------------------------










class CryptoError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message







class AppCryptoLayer:
    """Optional application-layer encryption wrapper using Fernet (AES-128-CBC + HMAC-SHA256))."""

    def __init__(self, enabled: bool, key: str | bytes | None = None):
        self.enabled = bool(enabled)
        self._key_bytes: bytes | None = None
        self._fernet: Fernet | None = None

        if self.enabled:
            raw_key = DEFAULT_SHARED_KEY if key is None else key
            if isinstance(raw_key, str):
                raw_key = raw_key.strip().encode("utf-8")
            try:
                self._fernet = Fernet(raw_key)
                self._key_bytes = raw_key
            except Exception as exc:
                raise CryptoError("INVALID_KEY", f"Invalid Fernet key format: {exc}") from exc






    def key_fingerprint(self) -> str:
        if not self.enabled or self._key_bytes is None:
            return "NONE"
        return hashlib.sha256(self._key_bytes).hexdigest()[:12]








    def protect(self, plaintext: bytes) -> bytes:
        """Encrypt application bytes in Secure modes; pass through untouıched otherwise"""
        if not isinstance(plaintext, (bytes, bytearray)):
            raise CryptoError("INVALID_INPUT", "Input to protect() must be bytes")
        data = bytes(plaintext)
        if not self.enabled:
            return data
        return self._fernet.encrypt(data)











    def unprotect(self, wire_bytes: bytes) -> bytes:
        """Decrypt application bytes in Secure modes; reject wrong keys or corrupted tokens"""
        if not isinstance(wire_bytes, (bytes, bytearray)):
            raise CryptoError("INVALID_INPUT", "Input to unprotect() must be bytes")
        data = bytes(wire_bytes)
        if not self.enabled:
            return data
        try:
            return self._fernet.decrypt(data)
        except InvalidToken as exc:
            raise CryptoError(
                "WRONG_KEY_OR_CORRUPT",
                "Fernet decryption failed (wrong shared key, plaintext on secure channel, or tampered ciphertext)",
            ) from exc









def format_wire_preview(wire_bytes: bytes, max_chars: int = 76) -> str:
    """Readable preview of bytes traveling inside TCP or HTTPS body"""
    try:
        text = wire_bytes.decode("utf-8")
    except UnicodeDecodeError:
        hex_str = wire_bytes[:32].hex()
        return f"<binary {len(wire_bytes)}B hex={hex_str}...>"
    clean = text.replace("\r", "\\r").replace("\n", "\\n")
    if len(clean) > max_chars:
        clean = clean[:max_chars] + "..."
    return f"{len(wire_bytes)}B | {clean}"











if __name__ == "__main__":
    sample = b'{"sender":"Client","text":"secret payload","ts":1798026000,"type":"TEXT"}'





    # 1. Passthrough mode (Default /  OBFS)
    plain_layer = AppCryptoLayer(enabled=False)
    wire_plain = plain_layer.protect(sample)
    assert wire_plain == sample
    assert plain_layer.unprotect(wire_plain) == sample




    # 2. Encrypted mode (Secure / Securfe OBFS)
    enc_layer = AppCryptoLayer(enabled=True)
    wire_enc = enc_layer.protect(sample)
    assert wire_enc != sample
    assert b"secret payload" not in wire_enc
    assert wire_enc.startswith(b"gAAAAA")
    assert enc_layer.unprotect(wire_enc) == sample




    # 3. Wrong key rejectionm
    wrong_layer = AppCryptoLayer(enabled=True, key=WRONG_TEST_KEY)
    try:
        wrong_layer.unprotect(wire_enc)
        raise AssertionError("Wrong key should have been rejected")
    except CryptoError as e:
        assert e.code == "WRONG_KEY_OR_CORRUPT"

    print("crypto_layer.py self-tests PASSED:")
    print("  Plain preview :", format_wire_preview(wire_plain))
    print("  Cipher preview:", format_wire_preview(wire_enc))
    print("  Key fingerprint:", enc_layer.key_fingerprint(), "vs wrong:", wrong_layer.key_fingerprint())