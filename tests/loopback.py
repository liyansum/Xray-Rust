"""Self-contained wire/UniProxy test. Never reads the supplied deployment files."""
import argparse
import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse
import uuid

IP = "127.0.0.1"
USER = "747676b7-69d1-4975-b5f0-827676feebdb"
UID = uuid.UUID(USER).bytes
PASSWORD = "test-server-key"
TROJAN = hashlib.sha224(USER.encode()).hexdigest().encode() + b"\r\n"
ANY = hashlib.sha256(USER.encode()).digest() + b"\x00\x02hi"
VISION = b"xtls-rprx-vision"


def short(n):
    return struct.pack("!H", n)


def exact(sock, n):
    data = bytearray()
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError(f"closed after {len(data)} / {n} bytes")
        data.extend(part)
    return bytes(data)


def packed(data):
    return short(len(data)) + data


def unpack(sock):
    return exact(sock, int.from_bytes(exact(sock, 2), "big"))


def socks(port):
    return b"\1" + socket.inet_aton(IP) + short(port)


def domain(name, port):
    return bytes([3, len(name)]) + name.encode() + short(port)


def vaddr(port):
    return short(port) + b"\1" + socket.inet_aton(IP)


def vless(port, command=1, flow=b""):
    addon = bytes([10, len(flow)]) + flow if flow else b""
    return b"\0" + UID + bytes([len(addon)]) + addon + bytes([command]) + (vaddr(port) if command != 3 else b"")


def frame(cmd, sid, body=b""):
    return struct.pack("!BIH", cmd, sid, len(body)) + body


def readframe(s):
    cmd, sid, size = struct.unpack("!BIH", exact(s, 7))
    return cmd, sid, exact(s, size)


def wait(predicate, msg, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError(msg)


def server(cls, handler):
    service = cls((IP, 0), handler)
    service.daemon_threads = True
    threading.Thread(target=service.serve_forever, daemon=True).start()
    return service


class Panel(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path, query = self.path.split("?", 1)
        assert urllib.parse.parse_qs(query) == dict(node_id=["1"], node_type=["trojan"], token=["local"])
        key = path.removeprefix("/api/v1/server/UniProxy/")
        state = self.server
        if key == "user":
            obj = state.users
        elif key == "config":
            obj = {"server_port": state.port, "routes": [{"action": "block", "match": ["blocked.test"]}]}
        elif key == "alivelist":
            state.alivelist += 1
            obj = {"alive": {"9": 0}}
        else:
            raise AssertionError(key)
        body = json.dumps(obj).encode()
        etag = '"' + hashlib.sha256(body).hexdigest() + '"'
        state.pulls += 1
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("ETag", etag)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        key = self.path.split("?")[0].split("/")[-1]
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        bad = key == "push" and self.server.fail_once
        if bad:
            self.server.fail_once = False
        self.server.posts.append((key, data, bad))
        self.send_response(500 if bad else 200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"data":true}')


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            if isinstance(self.request, tuple):
                data, sock = self.request
                self.server.sources.append(self.client_address)
                sock.sendto(data, self.client_address)
            else:
                self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                while data := self.request.recv(65536):
                    self.request.sendall(data)
        except ConnectionError:
            pass


def cipher(salt):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = hashlib.md5(PASSWORD.encode()).digest()
    return AESGCM(HKDF(hashes.SHA1(), 16, salt, b"ss-subkey").derive(key))


class Shadowsocks(socketserver.BaseRequestHandler):
    def handle(self):
        if isinstance(self.request, tuple):
            data, sock = self.request
            plain = cipher(data[:16]).decrypt(bytes(12), data[16:], None)
            assert plain.startswith(domain("proxy.test", 8010))
            salt = os.urandom(16)
            sock.sendto(salt + cipher(salt).encrypt(bytes(12), plain, None), self.client_address)
        else:
            sock = self.request
            aes = cipher(exact(sock, 16))
            expected = domain("proxy.test", 8010)
            plain = b""
            for i in range(2):
                length = aes.decrypt((i*2).to_bytes(12, "little"), exact(sock, 18), None)
                body = exact(sock, int.from_bytes(length, "big") + 16)
                plain += aes.decrypt((i*2+1).to_bytes(12, "little"), body, None)
                if len(plain) > len(expected):
                    break
            assert plain == expected + b"via-ss"
            salt = os.urandom(16)
            aes = cipher(salt)
            sock.sendall(salt + aes.encrypt(bytes(12), short(5), None)
                         + aes.encrypt((1).to_bytes(12, "little"), b"ss-ok", None))


def new_port():
    with socket.socket() as s:
        s.bind((IP, 0))
        return s.getsockname()[1]


class Env:
    def __init__(self, root, bench=False):
        self.root = root
        self.panel = panel = server(http.server.ThreadingHTTPServer, Panel)
        panel.users = {"users": [{"uuid": USER, "id": 9, "device_limit": 2}]}
        panel.pulls = panel.alivelist = 0
        panel.posts = []
        panel.fail_once = not bench
        panel.port = new_port()
        self.echo = server(socketserver.ThreadingTCPServer, Echo).server_address[1]
        self.udp = server(socketserver.ThreadingUDPServer, Echo)
        self.udp.sources = []
        self.ss = server(socketserver.ThreadingTCPServer, Shadowsocks)
        ssport = self.ss.server_address[1]
        self.ss_udp = socketserver.ThreadingUDPServer((IP, ssport), Shadowsocks)
        threading.Thread(target=self.ss_udp.serve_forever, daemon=True).start()
        self.cert = root / "cert.pem"
        key = root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-days", "1", "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", key, "-out", self.cert], check=True, stderr=subprocess.DEVNULL)
        self.ctx = ssl.create_default_context(cafile=str(self.cert))
        self.ctx.set_alpn_protocols(["http/1.1"])
        self.config = root / "config.yml"
        out = root / "out.json"
        out.write_text(json.dumps([dict(tag="warp", protocol="shadowsocks", settings={"servers": [
            dict(address=IP, port=ssport, method="aes-128-gcm", password=PASSWORD)]}),
                                   dict(tag="block", protocol="blackhole")]))
        route = root / "routes.json"
        route.write_text(json.dumps(dict(domainStrategy="IPIfNonMatch", rules=[
            dict(type="field", domain=["full:proxy.test"], outboundTag="warp"),
            dict(type="field", protocol=["bittorrent"], outboundTag="block"),
            dict(type="field", domain=["domain:deny.test"], outboundTag="block")])))
        self.config.write_text(f"""Log:
  Level: none
RouteConfigPath: {route}
OutboundConfigPath: {out}
ConnectionConfig:
  Handshake: 4
  ConnIdle: 60
  UplinkOnly: 1
  DownlinkOnly: 1
  BufferSize: 64
Nodes:
  - PanelType: NewV2board
    ApiConfig:
      ApiHost: "http://127.0.0.1:{panel.server_address[1]}"
      ApiKey: local
      NodeID: 1
      NodeType: Trojan
      Timeout: 3
      DeviceLimit: 0
    ControllerConfig:
      ListenIP: 127.0.0.1
      SendIP: 0.0.0.0
      UpdatePeriodic: {60 if bench else 1}
      EnableFallback: true
      FallBackConfigs:
        - SNI: localhost
          Alpn: http/1.1
          Dest: {self.echo}
          ProxyProtocolVer: 0
      CertConfig:
        CertMode: file
        CertFile: {self.cert}
        KeyFile: {key}
        RejectUnknownSni: true
""")

    def connect(self, ctx=None, name="localhost", session=None):
        raw = socket.create_connection((IP, self.panel.port), 5)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return (ctx or self.ctx).wrap_socket(raw, server_hostname=name, session=session)

    @contextlib.contextmanager
    def run(self, binary):
        logfile = self.root / "test.log"
        with logfile.open("w") as log:
            proc = subprocess.Popen([binary, "-c", self.config], stdout=log, stderr=log)
        try:
            def ready():
                if proc.poll() is not None:
                    raise RuntimeError(logfile.read_text())
                try:
                    with self.connect():
                        return True
                except OSError:
                    return False
            wait(ready, "server failed to start")
            yield proc
        except BaseException:
            print(logfile.read_text()[-2000:])
            raise
        finally:
            proc.terminate()
            proc.wait(10)


def basic(env):
    data = b"hello\x00world"
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        ctx = ssl.create_default_context(cafile=str(env.cert))
        ctx.maximum_version = version
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        with env.connect(ctx) as s:
            assert s.selected_alpn_protocol() == "h2"
            head = TROJAN + b"\1" + socks(env.echo) + b"\r\n"
            s.sendall(head[:20])
            s.sendall(head[20:] + data)
            assert exact(s, len(data)) == data
            session = s.session
        with env.connect(ctx, session=session) as s:
            assert s.session_reused, version
    with env.connect() as s:
        raw = b"GET /foo HTTP/1.1\r\nHost: localhost\r\n\r\n"
        s.sendall(raw)
        assert exact(s, len(raw)) == raw
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        env.connect(ctx, "wrong.test")
    except ssl.SSLError:
        pass
    else:
        raise AssertionError("unknown SNI accepted")
    print("PASS  TLS 1.2/1.3, resumption, SNI, ALPN, fallback, Trojan TCP")
    with env.connect() as s:
        head = vless(env.echo)
        s.sendall(head[:6])
        s.sendall(head[6:] + data)
        assert exact(s, len(data)+2) == bytes(2)+data
    for header, reply in [(TROJAN+b"\1"+socks(env.echo)+b"\r\n", b""), (vless(env.echo), bytes(2))]:
        with env.connect() as s:
            data = os.urandom(512*1024)
            s.sendall(header+data)
            assert exact(s, len(reply)+len(data)) == reply+data
    print("PASS  fragmented VLESS and large TCP transfers")
    for payload in [b"GET / HTTP/1.1\r\nHost: a.deny.test\r\n\r\n",
                    b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n", b"\x13BitTorrent protocol"]:
        with env.connect() as s:
            s.sendall(TROJAN+b"\1"+socks(env.echo)+b"\r\n"+payload)
            assert s.recv(32) == b""
    print("PASS  HTTP host override, blackhole, UniProxy audit, BitTorrent")
    port = env.udp.server_address[1]
    data = b"udp-data"
    with env.connect() as s:
        packet = socks(port)+short(len(data))+b"\r\n"+data
        s.sendall(TROJAN+b"\3"+socks(port)+b"\r\n"+packet)
        assert exact(s, len(packet)) == packet
    with env.connect() as s:
        s.sendall(vless(port, 2)+packed(data))
        assert exact(s, 2) == bytes(2) and unpack(s) == data
    print("PASS  Trojan UDP and VLESS UDP")


def test_ss(env):
    addr = domain("proxy.test", 8010)
    with env.connect() as s:
        s.sendall(TROJAN + b"\1"+addr+b"\r\nvia-ss")
        assert exact(s, 5) == b"ss-ok"
    with env.connect() as s:
        packet = addr + short(5)+b"\r\nss-ok"
        s.sendall(TROJAN+b"\3"+addr+b"\r\n"+packet)
        assert exact(s, len(packet)) == packet
    print("PASS  independent AES-128-GCM Shadowsocks TCP and UDP")


def anytls(env):
    for version in (1, 2):
        with env.connect() as s:
            s.sendall(ANY + frame(4, 0, f"v={version}".encode()))
            cmd, _, scheme = readframe(s)
            assert cmd == 6 and scheme.startswith(b"stop=8")
            if version == 2:
                assert readframe(s) == (10, 0, b"v=2")
            s.sendall(frame(8, 12))
            if version == 2:
                assert readframe(s) == (9, 12, b"")
            for stream_id in (7, 3):
                s.sendall(frame(1, stream_id)*2+frame(2, stream_id, socks(env.echo)[:2])
                          + frame(2, stream_id, socks(env.echo)[2:]+b"test"))
                if version == 2:
                    assert readframe(s) == (7, stream_id, b"")
                assert readframe(s) == (2, stream_id, b"test")
            data = os.urandom(65535)
            s.sendall(frame(2, 3, data))
            response = b""
            while len(response) < len(data):
                cmd, sid, body = readframe(s)
                assert (cmd, sid) == (2, 3)
                response += body
            assert response == data
            for connected in (0, 1):
                port = env.udp.server_address[1]
                stream = 9+connected
                request = domain("sp.v2.udp-over-tcp.arpa", 0) + bytes([connected]) + socks(port)
                packet = (b"" if connected else b"\0" + socks(port)[1:]) + packed(b"any-udp")
                s.sendall(frame(1, stream) + frame(2, stream, request+packet))
                if version == 2:
                    assert readframe(s) == (7, stream, b"")
                assert readframe(s) == (2, stream, packet)
            print(f"PASS  AnyTLS v{version}, multiplex, 65535 PSH, UoT connect and non-connect")
    with env.connect() as s:
        s.sendall(ANY + frame(1, 1))
        assert readframe(s)[0] == 5


def vision_block(data, cmd=1):
    return UID+bytes([cmd])+short(len(data))+short(3)+data+bytes(3)


def unpad(s):
    assert exact(s, 16) == UID
    cmd, length, padding = struct.unpack("!BHH", exact(s, 5))
    content = exact(s, length)
    exact(s, padding)
    return cmd, content


def vision(env):
    with env.connect() as s:
        data = b"hello"
        frame_data = vision_block(data)
        s.sendall(vless(env.echo, 1, VISION) + frame_data[:8])
        s.sendall(frame_data[8:17])
        s.sendall(frame_data[17:])
        assert exact(s, 2) == bytes(2)
        assert unpad(s) == (1, data)
        s.sendall(b"body")
        assert exact(s, 4) == b"body"
    with env.connect() as s:
        port = env.udp.server_address[1]
        data = packed(b"UDP")
        s.sendall(vless(port, 2, VISION+b"-udp443") + vision_block(data))
        assert exact(s, 2) == bytes(2)
        assert unpad(s) == (1, data)
    print("PASS  Vision fragmented framing, TCP and UDP")
    # Emulate a TLS 1.3 server flight and switch both directions to raw TCP.
    # Extra bytes after the last padded TLS record must never reach rustls.
    hello = b"\x03\x03"+bytes(32)+b"\0\x13\1\0"+packed(b"\0\x2b\0\2\3\4")
    flight = b"\x16\x03\x03"+packed(b"\2"+len(hello).to_bytes(3, "big")+hello)
    flight += b"\x17\x03\x03"+packed(bytes(20))
    suffix = b"raw-suffix"
    s = env.connect()
    s.sendall(vless(env.echo, 1, VISION)+vision_block(flight, 2))
    with socket.socket(fileno=s.detach()) as sock:
        sock.settimeout(5)
        sock.sendall(suffix)
        # Use MemoryBIO in the second check to read the final TLS record.
        assert exact(sock, 1) == b"\x17"
    bio_in, bio_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = env.ctx.wrap_bio(bio_in, bio_out, server_hostname="localhost")
    with socket.create_connection((IP, env.panel.port), 5) as sock:
        def flush():
            sock.sendall(bio_out.read())
        def receive_record():
            hdr = exact(sock, 5)
            bio_in.write(hdr + exact(sock, int.from_bytes(hdr[3:], "big")))
        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                flush()
                receive_record()
        tls.write(vless(env.echo, 1, VISION)+vision_block(flight, 2))
        sock.sendall(bio_out.read()+suffix)
        while True:
            try:
                reply = tls.read(4096)
                break
            except ssl.SSLWantReadError:
                receive_record()
        assert reply[:18] == bytes(2)+UID
        cmd, size, pad = struct.unpack("!BHH", reply[18:23])
        assert cmd == 2 and reply[23:23+size] == flight and len(reply) == 23+size+pad
        assert exact(sock, len(suffix)) == suffix
        data = os.urandom(256*1024)
        sock.sendall(data)
        assert exact(sock, len(data)) == data
    print("PASS  Vision TLS 1.3 direct switch, coalesced raw suffix, bidirectional payload")


def mux(env):
    data = b"mux-echo"
    with env.connect() as s:
        s.sendall(vless(0, 3)+packed(short(1)+b"\1\1\1"+vaddr(env.echo))+packed(data))
        assert exact(s, 2) == bytes(2)
        assert unpack(s) == b"\0\1\2\1" and unpack(s) == data
    before = len(env.udp.sources)
    addr = vaddr(env.udp.server_address[1])
    for flow in (b"", VISION):
        with env.connect() as s:
            block = packed(bytes(2)+b"\1\1\2"+addr+b"globalid")+packed(data)
            s.sendall(vless(0, 3, flow)+(vision_block(block) if flow else block))
            assert exact(s, 2) == bytes(2)
            resp = packed(bytes(2)+b"\2\1\2"+addr)+packed(data)
            if flow:
                assert unpad(s) == (1, resp)
            else:
                assert exact(s, len(resp)) == resp
    assert len(env.udp.sources) >= before+2
    assert env.udp.sources[-2] == env.udp.sources[-1]
    print("PASS  VLESS Mux TCP, XUDP and Vision XUDP reconnect")


def panel_test(env):
    state = env.panel
    wait(lambda: any(p[0] == "push" and not p[2] for p in state.posts), "traffic not retried")
    reports = [p[1]["9"] for p in state.posts if p[0] == "push"]
    assert all(a <= b for a, b in zip(reports[0], reports[1]))
    assert any(p[0] == "alive" and IP in p[1]["9"] for p in state.posts)
    assert state.alivelist >= 2
    with env.connect() as s:
        s.sendall(vless(env.echo)+b"live")
        assert exact(s, 6) == b"\0\0live"
        state.users = {"users": None}
        time.sleep(1.25)
        with env.connect() as check:
            check.sendall(vless(env.echo)+b"valid")
            assert exact(check, 7) == b"\0\0valid"
        state.users = {"users": []}
        assert s.recv(8) == b""
    with env.connect() as s:
        raw = vless(env.echo)+b"revoked"
        s.sendall(raw)
        assert exact(s, len(raw)) == raw
    state.users = {"users": [{"uuid": USER, "id": 9, "alive_ip": 0}]}
    time.sleep(1.3)
    count = state.alivelist
    time.sleep(1.2)
    assert state.alivelist == count
    with env.connect() as s:
        s.sendall(vless(env.echo)+b"again")
        assert exact(s, 7) == b"\0\0again"
    print("PASS  ETag, dual alive APIs, failed push retry, invalid snapshot, revoke, re-enable")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", nargs="?", default="target/debug/XrayR")
    parser.add_argument("--skip-ss", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        env = Env(Path(d))
        with env.run(args.binary):
            basic(env)
            anytls(env)
            mux(env)
            vision(env)
            if not args.skip_ss:
                test_ss(env)
            panel_test(env)
