"""Regression checks with temporary certificates and local services only."""
import argparse
from pathlib import Path
import signal
import socket
import tempfile
import time

from loopback import ANY, IP, TROJAN, Env, domain, exact, frame, packed, readframe, short, socks, unpack, vaddr, vless, wait


def any_fin(env, binary):
    config = env.config.read_text()
    for up, down in ((0, 0), (2, 4)):
        env.config.write_text(config.replace("UplinkOnly: 1", f"UplinkOnly: {up}")
                              .replace("DownlinkOnly: 1", f"DownlinkOnly: {down}"))
        check_any_fin(env, binary)
    print("PASS  AnyTLS v1/v2 FIN, queued data, target release and ID reuse with 0/0 and 2/4")


def check_any_fin(env, binary):
    with socket.create_server((IP, 0)) as listener, env.run(binary) as proc:
        fds = Path(f"/proc/{proc.pid}/fd")
        listener.settimeout(3)
        addr = socks(listener.getsockname()[1])
        for version in (1, 2):
            with env.connect() as s:
                s.sendall(ANY + frame(4, 0, f"v={version}".encode()))
                assert readframe(s)[0] == 6
                if version == 2:
                    assert readframe(s)[0] == 10
                s.sendall(frame(1, 2) + frame(2, 2, socks(env.echo) + b"alive"))
                if version == 2:
                    assert readframe(s) == (7, 2, b"")
                assert readframe(s) == (2, 2, b"alive")
                baseline = len(list(fds.iterdir())) if fds.is_dir() else None
                # Reuse the closed ID. No late FIN or SYNACK may reach the new stream.
                for tail in (b"final-data", b"x" * 65535):
                    s.sendall(frame(1, 1) + frame(2, 1, addr + b"hello"))
                    with listener.accept()[0] as upstream:
                        upstream.settimeout(3)
                        assert exact(upstream, 5) == b"hello"
                        if version == 2:
                            assert readframe(s) == (7, 1, b"")
                        s.sendall(frame(2, 1, tail) + frame(3, 1) + frame(2, 2, b"next"))
                        assert exact(upstream, len(tail)) == tail
                        assert upstream.recv(1) == b""
                        assert readframe(s) == (2, 2, b"next")
                        # Keep the target write half open. EOF alone does not
                        # prove the relay has released its end of the socket.
                        if baseline is not None:
                            wait(lambda: len(list(fds.iterdir())) <= baseline,
                                 "target socket retained after AnyTLS FIN", seconds=1)
                s.sendall(frame(1, 3) + frame(2, 3, addr + b"immediate") + frame(3, 3))
                with listener.accept()[0] as upstream:
                    upstream.settimeout(3)
                    assert exact(upstream, 9) == b"immediate"
                    assert upstream.recv(1) == b""
                s.sendall(frame(2, 2, b"last"))
                assert readframe(s) == (2, 2, b"last")


def report_reload(env, binary):
    def send(payload):
        with env.connect() as s:
            s.sendall(vless(env.echo) + payload)
            assert exact(s, len(payload)+2) == b"\0\0" + payload

    state = env.panel
    with env.run(binary) as proc:
        send(b"aaaabbbbcccc")
        state.fail_once = True
        proc.send_signal(signal.SIGHUP)
        wait(lambda: any(k == "push" and failed for k, _, failed in state.posts), "no failed push")
        send(b"zzzz")
    pushes = [(body["9"], bad) for key, body, bad in state.posts if key == "push"]
    assert pushes == [([12, 12], True), ([16, 16], False)], pushes
    print("PASS  reload transfers failed traffic, including immediate shutdown")


def unix_fallback(env, binary):
    path = env.root / "echo.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as backend:
        backend.bind(str(path))
        backend.listen()
        env.config.write_text(env.config.read_text().replace(f"Dest: {env.echo}", f"Dest: {path}"))
        with env.run(binary), env.connect() as s:
            backend.settimeout(3)
            request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
            s.sendall(request)
            with backend.accept()[0] as peer:
                peer.settimeout(3)
                assert exact(peer, len(request)) == request
                peer.sendall(b"ok")
                assert exact(s, 2) == b"ok"
    print("PASS  Unix socket fallback")


def udp_denied(env, binary):
    env.config.write_text(env.config.read_text().replace("Level: none", "Level: warning"))
    port = env.udp.server_address[1]
    rejected = domain("deny.test", port) + short(1) + b"\r\nx"
    probe = socks(port) + short(1) + b"\r\ny"
    with env.run(binary), env.connect() as s:
        s.sendall(TROJAN + b"\3" + socks(port) + b"\r\n" + rejected * 4 + probe)
        assert exact(s, len(probe)) == probe
        time.sleep(1.1)
        s.sendall(rejected * 3 + probe)
        assert exact(s, len(probe)) == probe
    accesses = (env.root / "test.log").read_text().count("deny.test")
    assert accesses == 2, accesses
    print("PASS  UDP explicit block cache expires and does not affect other destinations")


def reload_retry(env, binary):
    original = env.config.read_text().replace("Level: none", "Level: error")
    env.config.write_text(original)
    log = env.root / "test.log"
    with env.run(binary) as proc:
        env.config.write_text("Nodes: [\n")
        proc.send_signal(signal.SIGHUP)
        wait(lambda: "retry_secs=4" in log.read_text(), "failure did not back off", 6)
        rejected = log.read_text().count("reload rejected")
        time.sleep(2.3)
        assert log.read_text().count("reload rejected") == rejected
        proc.send_signal(signal.SIGHUP)
        wait(lambda: log.read_text().count("reload rejected") > rejected, "manual retry ignored", 1.5)
        pulls = env.panel.pulls
        env.config.write_text(original + "\n")
        wait(lambda: env.panel.pulls >= pulls+3, "new config did not bypass backoff", 3)
    print("PASS  invalid YAML backs off, SIGHUP and changed YAML retry immediately")


def udp_activity(env, binary):
    def packet(port, msg):
        return socks(port) + short(len(msg)) + b"\r\n" + msg

    env.config.write_text(env.config.read_text().replace("ConnIdle: 60", "ConnIdle: 300"))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, env.run(binary), env.connect() as s:
        udp.bind((IP, 0))
        udp.settimeout(3)
        a, b = udp.getsockname()[1], env.udp.server_address[1]
        s.sendall(TROJAN + b"\3" + socks(a) + b"\r\n" + packet(a, b"open"))
        data, src = udp.recvfrom(128)
        assert data == b"open"
        start = time.monotonic()
        for ts in (0, 30, 59, 62):
            time.sleep(max(0, ts + start - time.monotonic()))
            msg = f"response-{ts}".encode()
            udp.sendto(msg, src)
            assert exact(s, len(packet(a, msg))) == packet(a, msg)
        s.sendall(packet(b, b"second"))
        assert exact(s, len(packet(b, b"second"))) == packet(b, b"second")
        udp.sendto(b"next", src)
        assert exact(s, len(packet(a, b"next"))) == packet(a, b"next")
        s.sendall(packet(a, b"again"))
        assert udp.recvfrom(128) == (b"again", src)
    print("PASS  UDP downstream activity keeps socket across 60s and a second destination")


def mux_isolation(env, binary):
    def new(sid):
        return packed(short(sid) + b"\1\1\1" + vaddr(env.echo)) + packed(b"ok")

    with env.run(binary), env.connect() as s:
        s.sendall(vless(0, 3) + new(1))
        assert exact(s, 2) == bytes(2)
        assert unpack(s) == b"\0\1\2\1" and unpack(s) == b"ok"
        for bad in (b"\2\1\2" + vaddr(env.echo), b"\2\1\2", b"\1\1", b"\x80\1", b"\1\1\1" + vaddr(env.echo)):
            s.sendall(new(2))
            assert unpack(s) == b"\0\2\2\1" and unpack(s) == b"ok"
            s.sendall(packed(short(2) + bad) + packed(b"discard") + packed(short(1) + b"\2\1") + packed(b"next"))
            assert unpack(s) == b"\0\2\3\2"
            assert unpack(s) == b"\0\1\2\1" and unpack(s) == b"next"
        with env.connect() as a:
            a.sendall(ANY + frame(4, 0, b"v=2"))
            assert readframe(a)[0] == 6 and readframe(a)[0] == 10
            a.sendall(frame(1, 1) + frame(2, 1, socks(env.echo) + b"open"))
            assert readframe(a) == (7, 1, b"") and readframe(a) == (2, 1, b"open")
            a.sendall(frame(1, 2, b"bad") + frame(2, 1, b"ok"))
            assert readframe(a) == (3, 2, b"") and readframe(a) == (2, 1, b"ok")
    print("PASS  Mux and AnyTLS frame errors isolated, sibling and ID reuse intact")


def udp_sizes(env, binary):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u, env.run(binary), env.connect() as s:
        u.bind((IP, 0))
        u.settimeout(3)
        addr = socks(u.getsockname()[1])
        s.sendall(TROJAN + b"\3" + addr + b"\r\n" + addr + short(2) + b"\r\nhi")
        data, src = u.recvfrom(16)
        assert data == b"hi"
        for n in (0, 1, 1200, 65507, 2048, 12, 64000, 27):
            data = bytes(i % 251 for i in range(n))
            u.sendto(data, src)
            expect = addr + short(n) + b"\r\n" + data
            assert exact(s, len(expect)) == expect
    print("PASS  UDP replies 0 to 65507 bytes alternating with pooled small packets")


def dual_stack(env, binary):
    dns = env.root / "dns.json"
    dns.write_text('{"hosts":{"multi.test":["::1","127.0.0.1","127.0.0.1"]}}')
    env.config.write_text(f"DnsConfigPath: {dns}\n" + env.config.read_text().replace(
        "EnableFallback: true", "EnableDNS: true\n      DNSType: UseIP\n      EnableFallback: true"))
    with socket.create_server(("::1", 0), family=socket.AF_INET6) as v6, env.run(binary):
        v6.settimeout(3)
        port = v6.getsockname()[1]
        request = TROJAN + b"\1" + domain("multi.test", port) + b"\r\nhello"
        with socket.create_server((IP, port)) as v4, env.connect() as s:
            v4.settimeout(3)
            s.sendall(request)
            with v4.accept()[0] as upstream:
                upstream.settimeout(3)
                assert exact(upstream, 5) == b"hello"
        with env.connect() as s:
            s.sendall(request)
            with v6.accept()[0] as upstream:
                upstream.settimeout(3)
                assert exact(upstream, 5) == b"hello"
    print("PASS  UseIP prefers IPv4 even with AAAA first, falls back to IPv6 on refusal")


def half_close(env, binary):
    env.config.write_text(env.config.read_text().replace("CertMode: file", "CertMode: none"))
    env.connect = lambda: socket.create_connection((IP, env.panel.port), 5)
    with socket.create_server((IP, 0)) as listener, env.run(binary), env.connect() as s:
        listener.settimeout(3)
        s.sendall(TROJAN + b"\1" + socks(listener.getsockname()[1]) + b"\r\nabc")
        s.shutdown(socket.SHUT_WR)
        with listener.accept()[0] as u:
            u.settimeout(3)
            assert exact(u, 3) == b"abc" and u.recv(1) == b""
            for _ in range(4):
                time.sleep(0.4)
                u.sendall(b"ok")
                assert exact(s, 2) == b"ok"
            assert s.recv(1) == b""
    print("PASS  TCP half-close keeps active download beyond DownlinkOnly, then idles out")


def vision_end(env, binary):
    from loopback import VISION, unpad, vision_block
    greeting = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
    data = bytes(range(256)) * 100
    tail = data * 3
    with env.run(binary), env.connect() as s:
        s.sendall(vless(env.echo, 1, VISION) + vision_block(greeting, 0))
        assert exact(s, 2) == bytes(2)
        # A downlink End must leave the client free to finish its own framing.
        assert unpad(s) == (1, greeting)
        end = b"\1" + short(len(data)) + short(1300) + data + bytes(1300)
        s.sendall(end[:3])
        s.sendall(end[3:-1])
        assert exact(s, len(data)) == data
        # Finish padding and start the unframed TLS payload in the same record.
        s.sendall(end[-1:] + tail)
        assert exact(s, len(tail)) == tail
    print("PASS  Vision independent End, split header, multi-record content and padding, TLS tail")


def mux_pause(env, binary):
    from concurrent.futures import ThreadPoolExecutor
    data = bytes(range(256)) * 32768
    with socket.create_server((IP, 0)) as listener, env.run(binary), env.connect() as s:
        listener.settimeout(4)
        s.sendall(ANY + frame(4, 0, b"v=2") + frame(1, 1) +
                  frame(2, 1, socks(listener.getsockname()[1]) + b"start"))
        assert readframe(s)[0] == 6 and readframe(s)[0] == 10 and readframe(s) == (7, 1, b"")
        with listener.accept()[0] as u, ThreadPoolExecutor(1) as pool:
            u.settimeout(15)
            assert exact(u, 5) == b"start"
            sending = pool.submit(u.sendall, data)
            time.sleep(5.6)
            download = bytearray()
            while len(download) < len(data):
                cmd, sid, part = readframe(s)
                assert (cmd, sid) == (2, 1)
                download.extend(part)
            sending.result()
            assert download == data
            s.sendall(frame(8, 7))
            assert readframe(s) == (9, 7, b"")
    print("PASS  AnyTLS paused reader for >5s, full 8 MiB and following heartbeat")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", nargs="?", default="target/debug/XrayR")
    parser.add_argument("--long", action="store_true", help="also test a paused reader and 62 seconds of UDP activity")
    args = parser.parse_args()
    cases = [any_fin, mux_isolation, udp_sizes, dual_stack, half_close, report_reload, unix_fallback, udp_denied, reload_retry, vision_end]
    if args.long:
        cases.extend([mux_pause, udp_activity])
    for case in cases:
        with tempfile.TemporaryDirectory() as tmp:
            case(Env(Path(tmp), bench=True), args.binary)
