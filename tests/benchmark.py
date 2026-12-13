"""Linux loopback microbenchmark using the same TLS clients for both binaries."""
import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import tempfile
import time
import contextlib
from loopback import Env, TROJAN, ANY, frame, readframe, socks, vless, exact


def rss(proc):
    with open(f"/proc/{proc.pid}/status") as f:
        return int(next(line.split()[1] for line in f if line.startswith("VmRSS:")))


def cpu(proc):
    ticks = Path(f"/proc/{proc.pid}/stat").read_text().split()
    return (int(ticks[13]) + int(ticks[14])) / os.sysconf("SC_CLK_TCK")


def start(env, proto):
    s = env.connect()
    greeting = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    if proto == "trojan":
        s.sendall(TROJAN + b"\1" + socks(env.echo) + b"\r\n"+greeting)
    elif proto == "vless":
        s.sendall(vless(env.echo) + greeting)
        assert exact(s, 2) == bytes(2)
    else:
        s.sendall(ANY + frame(4, 0, b"v=2") + frame(1, 1) + frame(2, 1, socks(env.echo)+greeting))
        for expected in (6, 10, 7):
            assert readframe(s)[0] == expected
        assert readframe(s) == (2, 1, greeting)
        return s
    assert exact(s, len(greeting)) == greeting
    return s


def bench(env, proc, args):
    time.sleep(0.2)
    result = dict(start_kib=rss(proc))
    with contextlib.ExitStack() as connections:
        for _ in range(args.connections):
            connections.enter_context(start(env, "trojan"))
        time.sleep(0.3)
        result["idle_kib"] = rss(proc)
    data = os.urandom(32768)
    for protocol in ("trojan", "vless", "anytls"):
        packet = frame(2, 1, data) if protocol == "anytls" else data
        with start(env, protocol) as s:
            start_cpu = cpu(proc)
            start_time = time.perf_counter()
            for _ in range(args.mib * 4):
                s.sendall(packet * 8)
                if protocol == "anytls":
                    response = bytearray()
                    while len(response) < len(data) * 8:
                        cmd, stream, chunk = readframe(s)
                        assert (cmd, stream) == (2, 1)
                        response.extend(chunk)
                    assert response == data * 8
                else:
                    assert exact(s, len(data) * 8) == data * 8
            secs = time.perf_counter() - start_time
            result[protocol + "_cpu_ms"] = round((cpu(proc) - start_cpu)*1000, 2)
            result[protocol + "_mib_s"] = round(args.mib/secs, 2)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binaries", nargs="+")
    parser.add_argument("--connections", type=int, default=64)
    parser.add_argument("--mib", type=int, default=128)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--assets", help="directory containing route.json and geoip.dat")
    args = parser.parse_args()
    print(json.dumps(vars(args)), flush=True)
    runs = {b: [] for b in args.binaries}
    with tempfile.TemporaryDirectory() as d:
        env = Env(Path(d), bench=True)
        if args.assets:
            # Only routing assets. No deployment credentials, addresses or panel data.
            for source, dest in (("route.json", "routes.json"), ("geoip.dat", "geoip.dat")):
                shutil.copyfile(Path(args.assets)/source, env.root/dest)
            out = env.root/"out.json"
            out.write_text(out.read_text().replace('"warp"', '"cloudflare-warp"'))
        for i in range(args.runs):
            for binary in args.binaries[::(-1)**i]:
                with env.run(binary) as proc:
                    result = bench(env, proc, args)
                    print(binary, json.dumps(result), flush=True)
                    runs[binary].append(result)
    for binary, reports in runs.items():
        print("median", binary, json.dumps({k: statistics.median(r[k] for r in reports) for k in reports[0]}))
