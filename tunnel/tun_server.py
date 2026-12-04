"""WebSocket -> TCP bridge: the "unwrap" end of SSH-over-HTTP.

Listens on port 8080 inside the Codespace. A WebSocket client connecting
to /tun is bridged to the local sshd (first open port of 2222, 22).
Plain GET / returns a one-line status; GET /log returns the boot/server
log tail so the tunnel can be debugged from outside over plain HTTPS.
Python stdlib only.
"""
import base64
import hashlib
import os
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TARGET_PORTS = (2222, 22)
HOME = os.path.expanduser("~")


def pick_target():
    """用途：回傳第一個連得上的本機 SSH 埠，都不通回 None。"""
    for p in TARGET_PORTS:
        try:
            with socket.create_connection(("127.0.0.1", p), timeout=2):
                return p
        except OSError:
            continue
    return None


def recv_exact(conn, n):
    """用途：從 socket 讀滿 n 個位元組，連線關閉回 None。"""
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def read_frame(conn):
    """用途：讀一個 WebSocket 框，回 (opcode, payload)；斷線回 (None, b'')。"""
    head = recv_exact(conn, 2)
    if head is None:
        return None, b""
    b0, b1 = head
    opcode = b0 & 0x0F
    fin = bool(b0 & 0x80)
    masked = bool(b1 & 0x80)
    ln = b1 & 0x7F
    if ln == 126:
        ext = recv_exact(conn, 2)
        if ext is None:
            return None, b""
        ln = struct.unpack(">H", ext)[0]
    elif ln == 127:
        ext = recv_exact(conn, 8)
        if ext is None:
            return None, b""
        ln = struct.unpack(">Q", ext)[0]
    mask = recv_exact(conn, 4) if masked else b""
    if masked and mask is None:
        return None, b""
    payload = recv_exact(conn, ln) if ln else b""
    if payload is None:
        return None, b""
    if masked:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    if not fin:
        more_op, more = read_frame(conn)
        if more_op is None:
            return None, b""
        payload += more
    return opcode, payload


def send_frame(conn, opcode, payload):
    """用途：送一個未遮罩的 WebSocket 框（伺服器端規定不遮罩）。"""
    header = bytearray([0x80 | opcode])
    ln = len(payload)
    if ln < 126:
        header.append(ln)
    elif ln < 65536:
        header.append(126)
        header += struct.pack(">H", ln)
    else:
        header.append(127)
        header += struct.pack(">Q", ln)
    conn.sendall(bytes(header) + payload)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        """用途：關掉預設存取日誌，避免洗版。"""
        pass

    def do_GET(self):
        """用途：/tun 走 WebSocket 隧道；/log 回日誌；其他路徑回狀態行。"""
        if self.path == "/tun" and self.headers.get("Upgrade", "").lower() == "websocket":
            self.handle_tunnel()
            return
        if self.path == "/log":
            body = self.read_log()
        else:
            body = f"tunnel server up; sshd port: {pick_target()}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_log(self):
        """用途：讀開機日誌與伺服器日誌的尾段，供外部除錯。"""
        out = []
        for name in ("tunnel-boot.log", "tunnel-server.log"):
            path = os.path.join(HOME, name)
            try:
                with open(path, "rb") as f:
                    data = f.read()[-8000:]
                out.append(f"--- {name} ---\n".encode() + data)
            except OSError as e:
                out.append(f"--- {name}: {e} ---\n".encode())
        return b"\n".join(out)

    def handle_tunnel(self):
        """用途：完成 WebSocket 握手後，把連線與本機 sshd 雙向對接。"""
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode()).digest()
        ).decode()
        port = pick_target()
        if port is None:
            self.send_error(502, "no sshd port open")
            return
        tcp = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        conn = self.connection
        send_lock = threading.Lock()

        def tcp_to_ws():
            """用途：把 sshd 的回應包成 WebSocket 框送回客戶端。"""
            try:
                while True:
                    data = tcp.recv(16384)
                    if not data:
                        break
                    with send_lock:
                        send_frame(conn, 2, data)
            except OSError:
                pass
            finally:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        threading.Thread(target=tcp_to_ws, daemon=True).start()
        try:
            while True:
                opcode, payload = read_frame(conn)
                if opcode is None or opcode == 8:
                    break
                if opcode == 9:
                    with send_lock:
                        send_frame(conn, 10, payload)
                elif opcode in (1, 2):
                    tcp.sendall(payload)
        except OSError:
            pass
        finally:
            try:
                tcp.close()
            except OSError:
                pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
