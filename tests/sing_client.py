"""Drive a separate sing-box client over loopback, including an inner TLS server."""
import argparse
import json
import os
import socket
import ssl
import socketserver
import struct
import subprocess
import tempfile
from pathlib import Path
from loopback import Env, Echo, IP, USER, exact, server, socks, new_port, wait


def request(port, command, dest):
    s = socket.create_connection((IP, port), 6)
    s.sendall(b"\5\1\0")
    assert exact(s, 2) == b"\5\0"
    s.sendall(bytes([5, command, 0]) + socks(dest))
    assert exact(s, 3) == b"\5\0\0"
    kind = exact(s, 1)[0]
    exact(s, {1: 4, 4: 16}[kind])
    return s, struct.unpack("!H", exact(s, 2))[0]


def run(env, client, kind, flow="", encoding=None):
    port = new_port()
    inner = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    inner.load_cert_chain(env.cert, env.root / "key.pem")
    inner.minimum_version = ssl.TLSVersion.TLSv1_3

    class TLS(socketserver.BaseRequestHandler):
        def handle(self):
            with inner.wrap_socket(self.request, server_side=True) as stream:
                while data := stream.recv(65536):
                    stream.sendall(data)
                stream.unwrap().close()

    tls_echo = server(socketserver.ThreadingTCPServer, TLS)
    output = dict(type=kind, server=IP, server_port=env.panel.port, tls={
        "enabled": True, "server_name": "localhost", "certificate_path": str(env.cert)})
    if kind == "vless":
        output.update(uuid=USER, flow=flow, packet_encoding=encoding)
    else:
        output["password"] = USER
    config = dict(log=dict(level="warn"),
                  inbounds=[dict(type="socks", listen=IP, listen_port=port)],
                  outbounds=[output])
    path = env.root / "client.json"
    path.write_text(json.dumps(config))
    p = subprocess.Popen([client, "run", "-c", path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        def ready():
            if p.poll() is not None:
                raise RuntimeError("client stopped")
            try:
                with socket.create_connection((IP, port), 0.2):
                    return True
            except OSError:
                return False
        wait(ready, "client did not start")
        s, _ = request(port, 1, env.echo)
        with s:
            s.sendall(b"plain")
            assert exact(s, 5) == b"plain"
        print("PASS", kind, flow, encoding, "TCP")
        s, _ = request(port, 1, tls_echo.server_address[1])
        with env.ctx.wrap_socket(s, server_hostname="localhost") as stream:
            for n in (1024, 16384, 524288):
                data = os.urandom(n)
                stream.sendall(data)
                assert exact(stream, n) == data
            stream.unwrap().close()
        print("PASS", kind, flow, encoding, "inner TLS 1.3")
        s, relay = request(port, 3, 0)
        with s, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(5)
            data = bytes(3) + socks(env.udp.server_address[1]) + b"test datagram"
            udp.sendto(data, (IP, relay))
            assert udp.recv(1200) == data
        print("PASS", kind, flow, encoding, "UDP")
    finally:
        p.terminate()
        print(p.communicate(timeout=4)[0].decode()[-800:])
        tls_echo.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", nargs="?", default="target/debug/XrayR")
    parser.add_argument("--client", default="target/tools/sing-box")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        env = Env(Path(d), bench=True)
        with env.run(args.binary):
            run(env, args.client, "trojan")
            run(env, args.client, "vless", encoding="")
            run(env, args.client, "vless", flow="xtls-rprx-vision", encoding="xudp")
            run(env, args.client, "anytls")
