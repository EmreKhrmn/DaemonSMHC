import datetime
import ipaddress
import os
import queue
import socket
import ssl
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests
import urllib3
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from crypto_layer import format_wire_preview
from protocol import mode_uses_https, normalize_mode











# 256 KiB raw -> (close to)350 KiB base64 JSON -> (Close to)467 KiB Fernet ciphertext; 1 MiB gives safe headrıoom
MAX_FRAME_SIZE = 1024 * 1024

DEFAULT_TCP_PORT = 5400
DEFAULT_HTTPS_PORT = 5443
OBFS_ENDPOINT = "/api/obfs"
HEALTH_ENDPOINT = "/api/health"












class CarrierError(Exception):
    pass


def ensure_self_signed_cert(
    cert_path: str = "certs/server.crt",
    key_path: str = "certs/server.key",
) -> tuple[str, str]:
    """Generate a local self signed RSA TLS certifiücate if not already present"""
    if os.path.isfile(cert_path) and os.path.isfile(key_path):
        return cert_path, key_path

    cert_dir = os.path.dirname(cert_path)
    if cert_dir:
        os.makedirs(cert_dir, exist_ok=True)
    key_dir = os.path.dirname(key_path)
    if key_dir:
        os.makedirs(key_dir, exist_ok=True)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "TR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DaemonSMHC Local"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )

    with open(key_path, "wb") as kf:
        kf.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    with open(cert_path, "wb") as cf:
        cf.write(cert.public_bytes(serialization.Encoding.PEM))

    return cert_path, key_path














def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    """Read exactly n bytes from a TCP stream, returningg None on clean EOF"""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)












def _send_tcp_frame(sock: socket.socket, payload: bytes) -> None:
    if len(payload) > MAX_FRAME_SIZE:
        raise CarrierError(f"Frame size {len(payload)} exceeds max {MAX_FRAME_SIZE}")
    header = struct.pack("!I", len(payload))
    sock.sendall(header + payload)














def _recv_tcp_frame(sock: socket.socket) -> bytes | None:
    header = _recv_exact(sock, 4)
    if header is None:
        return None
    (length,) = struct.unpack("!I", header)
    if length == 0 or length > MAX_FRAME_SIZE:
        raise CarrierError(f"Invalid TCP frame length: {length}")
    return _recv_exact(sock, length)













class BaseCarrier:
    carrier_name = "BASE"

    def __init__(self, on_log=None):
        self._on_log = on_log
        self._recv_queue: queue.Queue[bytes] = queue.Queue()
        self._stop_event = threading.Event()

    def _log(self, msg: str) -> None:
        if self._on_log:
            self._on_log(msg)

    def start(self) -> None:
        raise NotImplementedError

    def send_frame(self, wire_bytes: bytes) -> None:
        raise NotImplementedError

    def recv_frame(self, timeout: float | None = None) -> bytes | None:
        try:
            return self._recv_queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def is_connected(self) -> bool:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError




#---------------------------------------------------------------------------------------------------------------------------------------------------













# ----------------------------------------------------
# Direct Plain TCP Carriers (Default & Secure modes)
# -----------------------------------------------------------
class TcpServerCarrier(BaseCarrier):
    carrier_name = "TCP"

    def __init__(self, host: str = "127.0.0.1", port: int = DEFAULT_TCP_PORT, on_log=None):
        super().__init__(on_log=on_log)
        self.host = host
        self.port = port
        self._server_sock: socket.socket | None = None
        self._client_sock: socket.socket | None = None
        self._client_addr = None
        self._send_lock = threading.Lock()
        self._thread: threading.Thread | None = None










    def start(self) -> None:
        self._stop_event.clear()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.host, self.port))
        s.listen(2)
        s.settimeout(0.5)
        self._server_sock = s
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        self._log(f"[TCP-SRV] Listening on {self.host}:{self.port} (4B length prefixead framing)")











    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                conn, addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with self._send_lock:
                if self._client_sock is not None:
                    try:
                        self._client_sock.close()
                    except OSError:
                        pass
                self._client_sock = conn
                self._client_addr = addr

            conn.settimeout(0.5)
            self._log(f"[TCP-SRV] Client connected from {addr[0]}:{addr[1]}")

            while not self._stop_event.is_set():
                try:
                    frame = _recv_tcp_frame(conn)
                except socket.timeout:
                    continue
                except (CarrierError, OSError) as exc:
                    if not self._stop_event.is_set():
                        self._log(f"[TCP-SRV] Receive error from {addr[0]}:{addr[1]}: {exc}")
                    break

                if frame is None:
                    self._log(f"[TCP-SRV] Client {addr[0]}:{addr[1]} disconnected")
                    break

                self._log(f"[TCP-SRV] RECV frame ({format_wire_preview(frame)})")
                self._recv_queue.put(frame)

            with self._send_lock:
                if self._client_sock is conn:
                    self._client_sock = None
                    self._client_addr = None
            try:
                conn.close()
            except OSError:
                pass













    def send_frame(self, wire_bytes: bytes) -> None:
        with self._send_lock:
            conn = self._client_sock
            if conn is None:
                raise CarrierError("No TCP client connected")
            try:
                _send_tcp_frame(conn, wire_bytes)
            except OSError as exc:
                raise CarrierError(f"TCP send failed: {exc}") from exc
        self._log(f"[TCP-SRV] SENT frame ({format_wire_preview(wire_bytes)})")










    def is_connected(self) -> bool:
        with self._send_lock:
            return self._client_sock is not None











    def close(self) -> None:
        self._stop_event.set()
        with self._send_lock:
            if self._client_sock is not None:
                try:
                    self._client_sock.close()
                except OSError:
                    pass
                self._client_sock = None
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._log("[TCP-SRV] Server carrier stopped")













#--------------------------------------------------------------------------------------------------------




class TcpClientCarrier(BaseCarrier):
    carrier_name = "TCP"









    def __init__(self, host: str = "127.0.0.1", port: int = DEFAULT_TCP_PORT, on_log=None):
        super().__init__(on_log=on_log)
        self.host = host
        self.port = port
        self._sock: socket.socket | None = None
        self._send_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._connected = False










    def start(self) -> None:
        self._stop_event.clear()
        try:
            sock = socket.create_connection((self.host, self.port), timeout=5.0)
        except OSError as exc:
            raise CarrierError(f"Failed to connect to TCP {self.host}:{self.port}: {exc}") from exc
        sock.settimeout(0.5)
        self._sock = sock
        self._connected = True
        self._thread = threading.Thread(target=self._recv_loop, daemon=True)
        self._thread.start()
        self._log(f"[TCP-CLI] Connected to {self.host}:{self.port} (4B length-prefixed framing)")












    def _recv_loop(self) -> None:
        while not self._stop_event.is_set() and self._sock is not None:
            try:
                frame = _recv_tcp_frame(self._sock)
            except socket.timeout:
                continue
            except (CarrierError, OSError) as exc:
                if not self._stop_event.is_set():
                    self._log(f"[TCP-CLI] Connection error: {exc}")
                break

            if frame is None:
                if not self._stop_event.is_set():
                    self._log("[TCP-CLI] Server closed TCP connection")
                break

            self._log(f"[TCP-CLI] RECV frame ({format_wire_preview(frame)})")
            self._recv_queue.put(frame)

        self._connected = False














    def send_frame(self, wire_bytes: bytes) -> None:
        with self._send_lock:
            if not self._connected or self._sock is None:
                raise CarrierError("Not connected to TCP server")
            try:
                _send_tcp_frame(self._sock, wire_bytes)
            except OSError as exc:
                self._connected = False
                raise CarrierError(f"TCP send failed: {exc}") from exc
        self._log(f"[TCP-CLI] SENT frame ({format_wire_preview(wire_bytes)})")










    def is_connected(self) -> bool:
        return self._connected






    def close(self) -> None:
        self._stop_event.set()
        self._connected = False
        with self._send_lock:
            if self._sock is not None:
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._log("[TCP-CLI] Client carrier closed")











#---------------------------------------------------------------------------------------------





















# --------------------------------------------------------------
# HTTPS OBFS Carriers (OBFS & Secure OBFS modes))]
# --------------------------------------------------------
class _ReusableThreadingHTTPSServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True






class HttpsServerCarrier(BaseCarrier):
    carrier_name = "HTTPS"






    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = DEFAULT_HTTPS_PORT,
        cert_path: str = "certs/server.crt",
        key_path: str = "certs/server.key",
        mode_label: str = "OBFS",
        on_log=None,
    ):
        super().__init__(on_log=on_log)
        self.host = host
        self.port = port
        self.cert_path = cert_path
        self.key_path = key_path
        self.mode_label = mode_label
        self._outbox: queue.Queue[bytes] = queue.Queue()
        self._httpd: _ReusableThreadingHTTPSServer | None = None
        self._thread: threading.Thread | None = None
        self._last_client_seen = 0.0









    def start(self) -> None:
        self._stop_event.clear()
        cert_file, key_file = ensure_self_signed_cert(self.cert_path, self.key_path)
        carrier = self




        class ObfsRequestHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"





            def log_message(self, format, *args):
                # Suppress default stderr spamü carrier logs cleanly through on_log
                return




            def _tls_info(self) -> str:
                if isinstance(self.connection, ssl.SSLSocket):
                    ver = self.connection.version() or "TLS"
                    cipher = self.connection.cipher()
                    cname = cipher[0] if cipher else "?"
                    return f"{ver}/{cname}"
                return "TLS"





            def do_GET(self):
                carrier._last_client_seen = time.monotonic()

                if self.path == HEALTH_ENDPOINT:
                    body = f"DaemonSMHC OK ({carrier.mode_label})".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("X-DaemonSMHC-Mode", carrier.mode_label)
                    self.end_headers()
                    self.wfile.write(body)
                    carrier._log(
                        f"[HTTPS-SRV] GET {HEALTH_ENDPOINT} -> 200 OK ({self._tls_info()}) from {self.client_address[0]}"
                    )
                    return

                if self.path == OBFS_ENDPOINT:
                    try:
                        outbound = carrier._outbox.get(timeout=0.8)
                    except queue.Empty:
                        self.send_response(204)
                        self.send_header("Content-Length", "0")
                        self.send_header("X-DaemonSMHC-Has-Data", "0")
                        self.end_headers()
                        return

                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(outbound)))
                    self.send_header("X-DaemonSMHC-Has-Data", "1")
                    self.end_headers()
                    self.wfile.write(outbound)
                    carrier._log(
                        f"[HTTPS-SRV] GET {OBFS_ENDPOINT} -> 200 OK ({self._tls_info()}) "
                        f"RES body ({format_wire_preview(outbound)})"
                    )
                    return

                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()






            def do_POST(self):
                carrier._last_client_seen = time.monotonic()

                if self.path != OBFS_ENDPOINT:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                try:
                    content_length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self.send_response(400)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                if content_length <= 0 or content_length > MAX_FRAME_SIZE:
                    self.send_response(413 if content_length > MAX_FRAME_SIZE else 400)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                req_body = self.rfile.read(content_length)
                carrier._log(
                    f"[HTTPS-SRV] POST {OBFS_ENDPOINT} ({self._tls_info()}) "
                    f"REQ body ({format_wire_preview(req_body)})"
                )
                carrier._recv_queue.put(req_body)

                # Piggyback any queued server messsage directly inside the HTTPS response body
                try:
                    reply = carrier._outbox.get_nowait()
                except queue.Empty:
                    reply = None

                if reply is not None:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(reply)))
                    self.send_header("X-DaemonSMHC-Has-Data", "1")
                    self.end_headers()
                    self.wfile.write(reply)
                    carrier._log(
                        f"[HTTPS-SRV] POST {OBFS_ENDPOINT} -> 200 OK "
                        f"RES body ({format_wire_preview(reply)})"
                    )
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", "0")
                    self.send_header("X-DaemonSMHC-Has-Data", "0")
                    self.end_headers()

        httpd = _ReusableThreadingHTTPSServer((self.host, self.port), ObfsRequestHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=cert_file, keyfile=key_file)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        self._httpd = httpd

        self._thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.25}, daemon=True)
        self._thread.start()
        self._log(
            f"[HTTPS-SRV] Listening on https://{self.host}:{self.port}{OBFS_ENDPOINT} "
            f"(TLS cert={cert_file})"
        )






    def send_frame(self, wire_bytes: bytes) -> None:
        if len(wire_bytes) > MAX_FRAME_SIZE:
            raise CarrierError(f"Frame size {len(wire_bytes)} exceeds max {MAX_FRAME_SIZE}")
        self._outbox.put(wire_bytes)
        self._log(f"[HTTPS-SRV] Queued frame for HTTPS response ({format_wire_preview(wire_bytes)})")






    def is_connected(self) -> bool:
        return self._last_client_seen > 0 and (time.monotonic() - self._last_client_seen) < 5.0







    def close(self) -> None:
        self._stop_event.set()
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except OSError:
                pass
            self._httpd = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._log("[HTTPS-SRV] HTTPS carrier stopped")






#----------------------------------------------------------------------------------------------------------------------







class HttpsClientCarrier(BaseCarrier):
    carrier_name = "HTTPS"







    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = DEFAULT_HTTPS_PORT,
        cert_path: str | None = "certs/server.crt",
        on_log=None,
    ):
        super().__init__(on_log=on_log)
        self.host = host
        self.port = port
        self.base_url = f"https://{host}:{port}"
        self.obfs_url = f"{self.base_url}{OBFS_ENDPOINT}"
        self.health_url = f"{self.base_url}{HEALTH_ENDPOINT}"
        self._verify: str | bool = cert_path if (cert_path and os.path.isfile(cert_path)) else False
        if self._verify is False:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self._post_session = requests.Session()
        self._poll_session = requests.Session()
        self._connected = False
        self._poll_thread: threading.Thread | None = None









    def start(self) -> None:
        self._stop_event.clear()
        try:
            resp = self._post_session.get(
                self.health_url,
                timeout=4.0,
                verify=self._verify,
                headers={"User-Agent": "DaemonSMHC-Client/1.0"},
            )
            resp.raise_for_status()
        except requests.RequestException as exc:
            raise CarrierError(f"HTTPS handshake/connect failed ({self.health_url}): {exc}") from exc

        self._connected = True
        verify_note = f"verified via {self._verify}" if isinstance(self._verify, str) else "self-signed (verify=False)"
        self._log(
            f"[HTTPS-CLI] Connected to {self.obfs_url} -> {resp.status_code} ({resp.text}) [{verify_note}]"
        )
        self._poll_thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._poll_thread.start()












    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                resp = self._poll_session.get(
                    self.obfs_url,
                    timeout=3.0,
                    verify=self._verify,
                    headers={"User-Agent": "DaemonSMHC-Client/1.0"},
                )
            except requests.RequestException as exc:
                if not self._stop_event.is_set():
                    self._connected = False
                    self._log(f"[HTTPS-CLI] Poll interrupted: {exc}")
                break

            if resp.status_code == 200 and resp.content:
                self._log(
                    f"[HTTPS-CLI] GET {OBFS_ENDPOINT} <- 200 OK "
                    f"RES body ({format_wire_preview(resp.content)})"
                )
                self._recv_queue.put(resp.content)
            elif resp.status_code == 204:
                continue
            else:
                time.sleep(0.15)











    def send_frame(self, wire_bytes: bytes) -> None:
        if not self._connected:
            raise CarrierError("HTTPS client is not connected")
        if len(wire_bytes) > MAX_FRAME_SIZE:
            raise CarrierError(f"Frame size {len(wire_bytes)} exceeds max {MAX_FRAME_SIZE}")

        try:
            resp = self._post_session.post(
                self.obfs_url,
                data=wire_bytes,
                timeout=6.0,
                verify=self._verify,
                headers={
                    "User-Agent": "DaemonSMHC-Client/1.0",
                    "Content-Type": "application/octet-stream",
                },
            )
            resp.raise_for_status()
        except requests.RequestException as exc:
            raise CarrierError(f"HTTPS POST failed: {exc}") from exc

        self._log(
            f"[HTTPS-CLI] POST {OBFS_ENDPOINT} -> {resp.status_code} "
            f"REQ body ({format_wire_preview(wire_bytes)})"
        )
        if resp.status_code == 200 and resp.content and resp.headers.get("X-DaemonSMHC-Has-Data") == "1":
            self._log(
                f"[HTTPS-CLI] POST {OBFS_ENDPOINT} <- 200 OK "
                f"RES body ({format_wire_preview(resp.content)})"
            )
            self._recv_queue.put(resp.content)








    def is_connected(self) -> bool:
        return self._connected






    def close(self) -> None:
        self._stop_event.set()
        self._connected = False
        self._post_session.close()
        self._poll_session.close()
        if self._poll_thread and self._poll_thread.is_alive():
            self._poll_thread.join(timeout=2.0)
        self._log("[HTTPS-CLI] HTTPS client closed")






def default_port_for_mode(mode: str) -> int:
    return DEFAULT_HTTPS_PORT if mode_uses_https(mode) else DEFAULT_TCP_PORT








def create_carrier(
    role: str,
    mode: str,
    host: str = "127.0.0.1",
    port: int | None = None,
    cert_path: str = "certs/server.crt",
    key_path: str = "certs/server.key",
    on_log=None,
) -> BaseCarrier:
    """Code that plugs in either the TCP or HTTPS carrier based on it'smode"""
    norm = normalize_mode(mode)
    use_https = mode_uses_https(norm)
    chosen_port = default_port_for_mode(norm) if port is None else port

    if role == "server":
        if use_https:
            return HttpsServerCarrier(
                host=host,
                port=chosen_port,
                cert_path=cert_path,
                key_path=key_path,
                mode_label=norm,
                on_log=on_log,
            )
        return TcpServerCarrier(host=host, port=chosen_port, on_log=on_log)

    if role == "client":
        if use_https:
            return HttpsClientCarrier(
                host=host,
                port=chosen_port,
                cert_path=cert_path,
                on_log=on_log,
            )
        return TcpClientCarrier(host=host, port=chosen_port, on_log=on_log)

    raise CarrierError(f"Unknown role: {role!r}")









if __name__ == "__main__":
    # Standalone self test for both TCP and HTTPS carriers (including a 256 KiiB payload)
    big_blob = os.urandom(256 * 1024)





    # 1. TCP carrier roundtrip
    srv_tcp = TcpServerCarrier("127.0.0.1", 15400)
    cli_tcp = TcpClientCarrier("127.0.0.1", 15400)
    try:
        srv_tcp.start()
        cli_tcp.start()
        cli_tcp.send_frame(b"ping-over-tcp")
        assert srv_tcp.recv_frame(timeout=2.0) == b"ping-over-tcp"
        srv_tcp.send_frame(big_blob)
        assert cli_tcp.recv_frame(timeout=3.0) == big_blob
    finally:
        cli_tcp.close()
        srv_tcp.close()







    # 2. HTTPS OBFS carrier roundtrip
    srv_https = HttpsServerCarrier("127.0.0.1", 15443, mode_label="obfs")
    cli_https = HttpsClientCarrier("127.0.0.1", 15443)
    try:
        srv_https.start()
        cli_https.start()
        cli_https.send_frame(b"ping-over-https")
        assert srv_https.recv_frame(timeout=2.0) == b"ping-over-https"
        srv_https.send_frame(big_blob)
        assert cli_https.recv_frame(timeout=3.0) == big_blob
    finally:
        cli_https.close()
        srv_https.close()

    print("carriers.py self-tests PASSED (TCP + HTTPS bidirectional 256 KiB rouınd-trips + self-signed cert)")