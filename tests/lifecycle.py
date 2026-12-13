"""Local DNS, PROXY, hot reload and panel port changes. No public network."""
from loopback import Env, server, Echo, IP, Path, tempfile, argparse, socketserver, socket, json
from loopback import exact, new_port, short, wait, TROJAN, domain, vless
import signal
import ssl
import subprocess
import time


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        request, udp = self.request
        assert request[12:].startswith(b"\x04echo\x04test\x00")
        end = request.index(b"\0", 12) + 5
        answer = b""
        if request[end-4:end-2] == short(1):
            answer = b"\xc0\x0c" + short(1) + short(1) + bytes(3)+b"\x3c" + short(4) + socket.inet_aton(IP)
        response = request[:2] + b"\x81\x80" + short(1) + short(bool(answer)) + bytes(4)
        udp.sendto(response + request[12:end] + answer, self.client_address)
        self.server.requests += 1


def probe(env, port):
    try:
        with socket.create_connection((IP, port), 1) as raw:
            with env.ctx.wrap_socket(raw, server_hostname="localhost") as s:
                s.sendall(vless(env.echo)+b"ready")
                return exact(s, 7) == b"\0\0ready"
    except (OSError, EOFError):
        return False


def lifecycle(env, binary):
    dns = server(socketserver.ThreadingUDPServer, Dns)
    dns.requests = 0
    path = env.root/"dns.json"
    path.write_text(json.dumps({"servers": [{"address": IP, "port": dns.server_address[1]}]}))
    original = f"DnsConfigPath: {path}\n"+env.config.read_text().replace(
        "EnableFallback: true", "EnableDNS: true\n      DNSType: UseIP\n      EnableFallback: true")
    env.config.write_text(original)
    with env.run(binary) as proc:
        with env.connect() as s:
            s.sendall(TROJAN+b"\1"+domain("echo.test", env.echo)+b"\r\ndns")
            assert exact(s, 3) == b"dns"
        assert dns.requests > 0
        print("PASS  plain DNS and Freedom dial")
        old = env.panel.port
        with socket.socket() as occupied:
            occupied.bind((IP, 0))
            occupied.listen()
            env.panel.port = occupied.getsockname()[1]
            time.sleep(1.3)
            assert probe(env, old)
        wait(lambda: probe(env, env.panel.port), "port move not retried")
        assert not probe(env, old)
        print("PASS  failed bind preserves listener, retry switches port")
        env.config.write_text("Nodes: [\n")
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.3)
        assert probe(env, env.panel.port)
        fallback = server(socketserver.ThreadingTCPServer, Echo)
        replacement = original.replace("EnableFallback: true", "EnableProxyProtocol: true\n      EnableFallback: true")
        replacement = replacement.replace("ProxyProtocolVer: 0", "ProxyProtocolVer: 1")
        replacement = replacement.replace("      CertConfig:", f"""        - SNI: localhost
          Path: /other
          Alpn: http/1.1
          Dest: {fallback.server_address[1]}
          ProxyProtocolVer: 2
      CertConfig:""")
        count = env.panel.pulls
        env.config.write_text(replacement)
        proc.send_signal(signal.SIGHUP)
        wait(lambda: env.panel.pulls >= count+3, "reload not completed")
        time.sleep(0.15)
        proxy1 = b"PROXY TCP4 192.0.2.2 192.0.2.1 1919 443\r\n"
        proxy2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c"+socket.inet_aton("192.0.2.2")+socket.inet_aton("192.0.2.1")+short(1919)+short(443)
        for proxy, resource in [(proxy1, b"/default"), (proxy2, b"/other?foo=1")]:
            with socket.create_connection((IP, env.panel.port), 4) as raw:
                raw.sendall(proxy)
                with env.ctx.wrap_socket(raw, server_hostname="localhost") as s:
                    data = b"GET "+resource+b" HTTP/1.1\r\nHost: localhost\r\n\r\n"
                    s.sendall(data)
                    assert exact(s, len(proxy)+len(data)) == proxy+data
        print("PASS  invalid reload preserves service, SIGHUP, PROXY v1/v2, fallback path")
        env.config.write_text(original)
        proc.send_signal(signal.SIGHUP)
        wait(lambda: probe(env, env.panel.port), "restore failed")
        with env.connect() as s:
            old_cert = s.getpeercert(True)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-days", "1", "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", env.root/"next.key", "-out", env.cert], check=True, stderr=subprocess.DEVNULL)
        time.sleep(3.2)
        assert probe(env, env.panel.port)
        (env.root/"next.key").replace(env.root/"key.pem")
        ctx = ssl.create_default_context(cafile=str(env.cert))
        def fresh_cert():
            try:
                with env.connect(ctx) as s:
                    return s.getpeercert(True) != old_cert
            except OSError:
                return False
        wait(fresh_cert, "new certificate not loaded")
        print("PASS  mismatched certificate rejected, complete replacement activated")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", nargs="?", default="target/debug/XrayR")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        lifecycle(Env(Path(d)), args.binary)
