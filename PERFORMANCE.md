# Go 和 Rust 同机对照

本报告记录移植阶段的 GNU 动态链接版本。GitHub Release 使用 x86-64-v3 musl 静态构建，文件大小、内存分配和吞吐可能不同。

## 测量结果

以下为五轮独立进程的中位数。每轮交替两版的运行顺序。相对变化以 Go 版为基准。CPU 列表示完成固定数据量花费的进程 CPU 毫秒，数值越低消耗越少。

| 指标 | Go | Rust | 相对变化 |
| --- | ---: | ---: | ---: |
| 启动后 RSS | 29.81 MiB | 9.32 MiB | -68.7% |
| 64 条空闲 Trojan 连接的 RSS | 31.63 MiB | 11.13 MiB | -64.8% |
| Trojan 进程 CPU 时间 | 1130.00 ms | 770.00 ms | -31.9% |
| Trojan 回环吞吐 | 135.71 MiB/s | 148.83 MiB/s | +9.7% |
| VLESS 进程 CPU 时间 | 1090.00 ms | 720.00 ms | -33.9% |
| VLESS 回环吞吐 | 138.84 MiB/s | 138.34 MiB/s | -0.4% |
| AnyTLS 进程 CPU 时间 | 1350.00 ms | 970.00 ms | -28.1% |
| AnyTLS 回环吞吐 | 129.81 MiB/s | 138.16 MiB/s | +6.4% |

本组结果中，Rust 的固定内存开销和三种协议的进程 CPU 时间均较低。Trojan 和 AnyTLS 吞吐中位数较高，VLESS 低约 0.4%，两版的逐轮范围重叠。没有据此判定 VLESS 吞吐有显著变化。

两版 Linux x86-64 文件大小分别为 21,393,568 和 10,318,792 字节。Go 使用静态构建，本次测试使用的 Rust 程序会加载系统运行库。文件大小与进程内存是不同指标。

## 条件与边界

- 2026-12-13，Debian 12 x86-64，4 个可用逻辑 CPU，AMD EPYC 虚拟环境。Go 1.27.4 使用原仓库 build.sh 的 CGO_ENABLED=0 和 GOAMD64=v3。Rust 1.100.1 使用锁定依赖和 release 配置，thin LTO，默认 x86_64-unknown-linux-gnu 目标。
- 同一台机器上的本地模拟面板、一个用户、一张临时 P-256 证书、TLS 1.3 客户端和 TCP 回显目标。读取原版 v1.0.0 的 route.json 及 geoip.dat，用本地生成的配置替换所有服务地址和凭据。吞吐测量命中节点默认直连，未经过真实 Shadowsocks 中转。客户端和目标端都开启 TCP_NODELAY。
- 启动后完成一次就绪握手，再读取 /proc 进程 RSS。建立 64 个已认证、已转发并保持打开的 Trojan 连接，再读 RSS。此值包含固定运行开销，不能直接除以连接数来估算单连接成本。关闭这些连接后再做数据测试。
- 每个协议使用单连接，VLESS 为空 flow，AnyTLS v2 为单个活动子流。客户端每批发 256 KiB，收齐并核对回显后再发下一批，累计每个协议每轮上行 256 MiB、下行 256 MiB。吞吐以单向 256 MiB 除以总时间计算。CPU 取 /proc 进程 stat 的用户和系统时钟滴答之差，不计客户端、面板或回显服务，排除首次握手。
- 本次测试用于估计这一工作负载下的变化。Python 客户端、虚拟机调度和回环网络都会影响吞吐，特别是小批量等待回显的情况。没有测量公网长时稳定性、真实用户规模、高并发建连、Vision splice、跨地区网络、QUIC 吞吐和真实中转的 CPU 成本。不要按表中比例估算线上容量。

## 复测

需准备 Go 工具链及原版 v1.0.0 的 route.json 和 geoip.dat。将这两份文件放入 XrayR/ 后使用 --assets 选项。省略后使用回环测试内置的精简规则，结果不能直接横向比较。

```sh
./build.sh
mkdir -p target .reference
git clone --depth 1 --branch v1.0.0 https://github.com/liyansum/Xray.git .reference/Xray
BINARY="$PWD/target/go-reference-v3"
(cd .reference/Xray && BINARY="$BINARY" sh build.sh)
python3 tests/benchmark.py --assets XrayR --mib 256 --runs 5 --connections 64 target/go-reference-v3 dist/XrayR
```

## 原始数据

每行是一次独立进程的采样。RSS 单位为 KiB，CPU 单位为 ms，吞吐单位为 MiB/s。

```text
{"binaries": ["target/go-reference-v3", "dist/XrayR"], "connections": 64, "mib": 256, "runs": 5, "assets": "XrayR"}
target/go-reference-v3 {"start_kib": 30532, "idle_kib": 32392, "trojan_cpu_ms": 1190.0, "trojan_mib_s": 106.93, "vless_cpu_ms": 1090.0, "vless_mib_s": 136.1, "anytls_cpu_ms": 1330.0, "anytls_mib_s": 118.81}
dist/XrayR {"start_kib": 9188, "idle_kib": 11308, "trojan_cpu_ms": 820.0, "trojan_mib_s": 133.49, "vless_cpu_ms": 710.0, "vless_mib_s": 138.34, "anytls_cpu_ms": 930.0, "anytls_mib_s": 141.56}
dist/XrayR {"start_kib": 9488, "idle_kib": 11488, "trojan_cpu_ms": 680.0, "trojan_mib_s": 158.15, "vless_cpu_ms": 720.0, "vless_mib_s": 138.36, "anytls_cpu_ms": 940.0, "anytls_mib_s": 133.85}
target/go-reference-v3 {"start_kib": 30524, "idle_kib": 32000, "trojan_cpu_ms": 1230.0, "trojan_mib_s": 91.91, "vless_cpu_ms": 1190.0, "vless_mib_s": 109.53, "anytls_cpu_ms": 1350.0, "anytls_mib_s": 125.03}
target/go-reference-v3 {"start_kib": 31556, "idle_kib": 34220, "trojan_cpu_ms": 1090.0, "trojan_mib_s": 136.03, "vless_cpu_ms": 1140.0, "vless_mib_s": 138.84, "anytls_cpu_ms": 1330.0, "anytls_mib_s": 155.88}
dist/XrayR {"start_kib": 9576, "idle_kib": 11396, "trojan_cpu_ms": 770.0, "trojan_mib_s": 148.83, "vless_cpu_ms": 800.0, "vless_mib_s": 132.61, "anytls_cpu_ms": 980.0, "anytls_mib_s": 132.49}
dist/XrayR {"start_kib": 9544, "idle_kib": 11304, "trojan_cpu_ms": 800.0, "trojan_mib_s": 122.05, "vless_cpu_ms": 760.0, "vless_mib_s": 137.25, "anytls_cpu_ms": 970.0, "anytls_mib_s": 138.16}
target/go-reference-v3 {"start_kib": 30440, "idle_kib": 32868, "trojan_cpu_ms": 1130.0, "trojan_mib_s": 155.33, "vless_cpu_ms": 1050.0, "vless_mib_s": 150.54, "anytls_cpu_ms": 1350.0, "anytls_mib_s": 129.81}
target/go-reference-v3 {"start_kib": 28352, "idle_kib": 31756, "trojan_cpu_ms": 1120.0, "trojan_mib_s": 135.71, "vless_cpu_ms": 1040.0, "vless_mib_s": 138.99, "anytls_cpu_ms": 1360.0, "anytls_mib_s": 130.11}
dist/XrayR {"start_kib": 9640, "idle_kib": 11580, "trojan_cpu_ms": 700.0, "trojan_mib_s": 166.58, "vless_cpu_ms": 690.0, "vless_mib_s": 175.44, "anytls_cpu_ms": 980.0, "anytls_mib_s": 155.45}
median target/go-reference-v3 {"start_kib": 30524, "idle_kib": 32392, "trojan_cpu_ms": 1130.0, "trojan_mib_s": 135.71, "vless_cpu_ms": 1090.0, "vless_mib_s": 138.84, "anytls_cpu_ms": 1350.0, "anytls_mib_s": 129.81}
median dist/XrayR {"start_kib": 9544, "idle_kib": 11396, "trojan_cpu_ms": 770.0, "trojan_mib_s": 148.83, "vless_cpu_ms": 720.0, "vless_mib_s": 138.34, "anytls_cpu_ms": 970.0, "anytls_mib_s": 138.16}
```
