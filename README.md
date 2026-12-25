# DaemonSMHC - Secure Modes & HTTPS Carrier (CEN437 Project 4B)

Student: Emre Kahraman
Student ID: 2022555035
Submission type: Solo (1 student) (I have no team)
Tested on: Windows, Python 3.14.3

So this is **DaemonSMHC** (stands for Secure Modes and HTTPS Carrier), my standalone client-server messaging & small file transfer app for Project 4B. It runs in four operating modes that you pick when starting the server and client: `default`, `secure`, `obfs`, and `secure-obfs`. Both sides can send and recieve text messages and files up to 256 KiB in every single mode, and every recieved file gets checked with SHA-256 so we know it matches the original file byte-for-byte.

### Setup & Dependencies

Everything runs in a normal terminal. Just install the packages from `requirements.txt`:

```bash
python -m pip install -r requirements.txt
```

Exact versions I tested with:
- `cryptography==51.0.1` (used for Fernet encryption in the Secure modes and for generating the local self-signed TLS certficate in Python so you dont need OpenSSL installed on Windows)
- `requests==2.34.2` (for sending HTTPS POST/GET calls in the OBFS modes)
- `customtkinter==6.0.0` (desktop GUI windows for the server and client)


## How the Code is Split Up (Why I Didnt Write 4 Seperate Apps)

The main thing I wanted to avoid was copy-pasting the whole app four times for the four modes. So I broke the pipeline into three pieces that dont really care what the other ones are doing:

1. `protocol.py` - Handles the mode names/flags and builds or validates the UTF-8 JSON envelopes (`TEXT` and `FILE`). Also enforces the 256 KiB file limit, cleans filenames (no path traversal or illegal chars), and checks SHA-256 hashes on decode.
2. `crypto_layer.py` - Optional application-layer encryption wrapper (`AppCryptoLayer`). In `default` and `obfs` it basicly just passes the JSON bytes straight through untouched. In `secure` and `secure-obfs` it encrypts with Fernet before handing bytes to the carrier, and decrypts/verifies when bytes come back.
3. `carriers.py` - Contains both the plain TCP carrier (`TcpServerCarrier` / `TcpClientCarrier`) and the HTTPS OBFS carrier (`HttpsServerCarrier` / `HttpsClientCarrier`), plus the self-signed cert helper. Both carriers expose the exact same `start()`, `send_frame(bytes)`, `recv_frame(timeout)`, and `close()` methods.

Then `server_app.py` and `client_app.py` just plug in the selected carrier + crypto layer and run one unified path for every mode:
- Outgoing: `encode_message()` -> `crypto.protect()` -> `carrier.send_frame()`
- Incoming: `carrier.recv_frame()` -> `crypto.unprotect()` -> `decode_message()`

`test_all_modes.py` is the automated test script I wrote to verify all four modes + wroıng-key rejection automatically and save the full transcript into `evidence/test_all_modes.log`.


## The Fourr Operating Modes & How to Run Them

Quicök summary of what each mode actually does on the wire:
- **Default** (`--mode default`, default port `5400`): No app-layer encryption, plain TCP with 4-byte length prefix. You can literally read the JSON in the wire log.
- **Secure** (`--mode secure`, default port `5400`): App-layer Fernet encryption over plain TCP. Wire frames show `gAAAAA...` tokens instead of readable JSON.
- **OBFS** (`--mode obfs`, default port `5443`): No app-layer encryption (so the payload inside the HTTP body is plain JSON), carried inside HTTPS requests/responses over TLS at `/api/obfs`.
- **Secure OBFS** (`--mode secure-obfs`, default port `5443`): App-layer Fernet encryption AND carried inside HTTPS requests/responses over TLS at `/api/obfs`.

To run manually, open two terminals inside the `DaemonSMHC` folder. Start the server first, click **Start Server** (or pass `--autostart`), then start the client in the same mode and click **Connect** (or pass `--autoconnect`). The active mode is always shown in the colored banner at the top of both windows, and you can also switch modes from the dropdown after stopping/disconnecting.

**1. Default Mode (Plain TCP, no app encryption)**
```bash
# Terminal 1 - Server
python server_app.py --mode default

# Terminal 2 - Client
python client_app.py --mode default
```

**2. Secure Mode (Fernet encryption over Plain TCP)**
```bash
# Terminal 1 - Server
python server_app.py --mode secure

# Terminal 2 - Client
python client_app.py --mode secure
```

**3. OBFS Mode (Plaintext JSON inside HTTPS)**
```bash
# Terminal 1 - Server
python server_app.py --mode obfs

# Terminal 2 - Client
python client_app.py --mode obfs
```

**4. Secure OBFS Mode (Fernet encryption inside HTTPS)**
```bash
# Terminal 1 - Server
python server_app.py --mode secure-obfs

# Terminal 2 - Client
python client_app.py --mode secure-obfs
```

Once connected, type a message and hit Enter / **Send Text**, or click **Send File (<=256KiB)** on either window to send a file (there are two ready sample files in `samples/`: `client_note.txt` and a 48 KiB binary file `server_blob.bin`). Recieved files get saved automatically into `received/server/<mode>/` and `received/client/<mode>/`.

### Testing Wrong-Key Rejection
If you want to see the wrong-key check live in `secure` or `secure-obfs`, leave the server on the normal key and either check **Use Wrong Key** in the client window before connecting or launch the client with:
```bash
python client_app.py --mode secure --wrong-key
```
When the client sends something, the server rejects it (`[DECRYPT REJECTED]` in the chat panel, `WRONG_KEY_OR_CORRUPT` in the log, and increments `Rejected`) instead of printing garbled bytes as a valid message.

### Running the Automated Test Script
If you just want to verify everything in one go withoyut clicking through all 4 modes manually:
```bash
python test_all_modes.py
```
It runs each mode on its own local test port (`16400`, `16401`, `16443`, `16444`), sends text & files both ways, checks byte-for-byte equality and SHA-256 hashes, verifies plaintext vs Fernet ciphertext on the wire, checks TLS/HTTPS logs in OBFS modes, tests wrong-key rejection on both Secure modes (`16402`, `16445`), and writes the full output to `evidence/test_all_modes.log`.


## Message Format, Framing, Fixed Key & HTTPS Notes

### Application Message Format (UTF-8 JSON)
Messages are serialized deterministically with `json.dumps(..., sort_keys=True, separators=(",", ":"))` and encoded as UTF-8.

A `TEXT` message looks like this:
```json
{"sender":"Client","text":"Hello Server!","ts":1798026000,"type":"TEXT"}
```

A `FILE` message includes the sanitized filename, byte size, 64-char SHA-256 hex digest, and base64-encoded file contents (capped at `262144` bytes / 256 KiB before base64):
```json
{"data":"<base64_bytes>","filename":"client_note.txt","sender":"Client","sha256":"<64_hex_chars>","size":168,"ts":1798026000,"type":"FILE"}
```
When a `FILE` message arrives, `protocol.py` decodes the base64 strictly, checks that `len(raw_bytes) == size`, and recomputes `hashlib.sha256(raw_bytes).hexdigest()` against the declared `sha256`. Any mismatch or oversized payload raises `ProtocolError` and gets dropped safely.

### TCP Framing (`default` & `secure`)
Because TCP is just a byte stream and a single `recv()` can return half a message or two messages glued together, `carriers.py` prepends a 4-byte big-endian unsigned length (`struct.pack("!I", len(payload))`) to every outgoing frame. On the receiving end `_recv_exact()` loops until all 4 header bytes and then all `length` payload bytes have been read (with a 1 MiB max frame guard so base64 + Fernet overhead on a 256 KiB file still fits easily).

### Fixed Shared Key (`secure` & `secure-obfs`)
Application-layer encryption uses standard **Fernet** (`AES-128-CBC` + `HMAC-SHA256` from `cryptography.fernet`) with a fixed symmetric key stored locally in `crypto_layer.py` (no key exchange or rotation needed for 4B):
- Shared key: `RGFlbW9uU01IQy1DRU40MzctNEItU2hhcmVkS2V5MzI=`
- Wrong test key (for `--wrong-key`): `RGFlbW9uU01IQy1XUk9ORy1LRVktRk9SLVRFU1RJTkc=`

You can also pass a diferent key with `--key <fernet_key>` or paste one in the GUI. Since Fernet authenticates ciphertext with HMAC before decrypting, a wrong key or modified byte always triggers `InvalidToken`, which `AppCryptoLayer.unprotect()` catches and converts to `CryptoError("WRONG_KEY_OR_CORRUPT")`.

### HTTPS Carrier (`obfs` & `secure-obfs`)
In the two OBFS modes, `HttpsServerCarrier` starts a `ThreadingHTTPServer` wrapped with `ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)` on `https://127.0.0.1:5443`. On first startup `ensure_self_signed_cert()` generates a 2048-bit self-signed RSA certficate (`certs/server.crt` and `certs/server.key`) with SAN entries for `localhost` and `127.0.0.1`. The client verifies against `certs/server.crt` (or falls back gracefully if connecting to a remote host without the cert file).

The HTTPS endpoints are:
- `GET /api/health` - Quick TLS handshake check when the client connects.
- `POST /api/obfs` - Client sends its frame (plain JSON in `obfs`, Fernet token in `secure-obfs`) inside the HTTPS request body. If the server has an outbound message queued, it piggybacks it right back in the `200 OK` HTTPS response body.
- `GET /api/obfs` - Lightweight background poll (`200 OK` with body when the server sends a text/file, or `204 No Content` on timeout) so the server can initiate text messages and file transfers whenever you click send in the server GUI.


## Demo Evidence Included

All test outputs and screenshots are included in the archive:
- `evidence/test_all_modes.log` - Full timestamped log from `python test_all_modes.py` showing all 4 modes passing bidirectional text + file transfers (with matching SHA-256 hashes), plaintext vs Fernet wire previews, TLS/HTTPS `/api/obfs` requests/responses, and wrong-key rejection.
- `screenshots/M00_test_all_modes_pass.png` - Terminal output of `test_all_modes.py` passing all checks.
- `screenshots/M01_mode_default.png` - Side-by-side Server & Client in Default mode (plain TCP, readable JSON in wire log, text + SHA-256 verified files both ways).
- `screenshots/M02_mode_secure.png` - Side-by-side Secure mode (plain TCP, `gAAAAA...` Fernet ciphertext in wire log, decrypted text + verified files both ways).
- `screenshots/M02b_wrong_key_reject.png` - Secure mode with Client using Wrong Key (`[DECRYPT REJECTED]` on Server, zero unreadable data shown).
- `screenshots/M03_mode_obfs.png` - Side-by-side OBFS mode (`POST`/`GET /api/obfs` over TLS with plaintext JSON inside HTTPS bodies).
- `screenshots/M04_mode_secure_obfs.png` - Side-by-side Secure OBFS mode (`POST`/`GET /api/obfs` over TLS carrying `gAAAAA...` Fernet ciphertext).


## Note on AI Assistance

Just to be transparent about tool usage: AI assistance was used ONLY for helping with the visual user-interface design and presentation side of the desktop apps — specifically laying out the `customtkinter` GUI widgets, styling/colors of the mode banners and frames, and wiring up how already-provided text/log/stat data gets displayed inside the UI panels. All of the actual networking, TCP framiing, HTTPS/TLS carrier setup, Fernet encryption & wrong-key handling, JSON protocol design, file transfer & SHA-256 validation, error handling, logging, automated testing, debugging, and this documentation were implemented and handled by me directly.
