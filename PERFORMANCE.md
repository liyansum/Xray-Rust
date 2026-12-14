# Rust v1.1.0 与 v1.0.0 的本地对照

## 主要结果

对照组为 GitHub v1.0.0 的同名二进制，测试前核对 SHA-256。以下为完成固定工作量所用的服务端 CPU 时间，单位 ms。每轮交替调整顺序，取 9 轮中位数。混合负载先按轮汇总各项 CPU 时间再取中位数。

| 负载 | musl 1.0.0 → 1.1.0 | glibc 1.0.0 → 1.1.0 |
| --- | ---: | ---: |
| 混合负载，完整一轮 | 1,329.07 → 867.98 | 760.25 → 725.30 |
| Vision 普通 TCP 上行 | 208.91 → 71.77 | 69.93 → 67.55 |
| Vision 内层 TLS 1.2 上行 | 211.34 → 75.36 | 75.94 → 54.10 |
| Vision 内层 TLS 1.3 上行 | 28.27 → 28.91 | 30.95 → 28.40 |
| Vision 普通 TCP 下行 | 45.88 → 47.85 | 38.58 → 51.43 |
| Vision 内层 TLS 1.2 下行 | 54.62 → 54.82 | 63.96 → 56.06 |
| Vision 内层 TLS 1.3 下行 | 41.91 → 46.61 | 43.21 → 45.82 |
| XUDP 小回包 | 197.73 → 100.92 | 91.13 → 87.35 |
| AnyTLS 回显 | 205.47 → 138.52 | 99.69 → 88.83 |
| VLESS Mux 回显 | 140.62 → 126.16 | 92.30 → 114.34 |
| VLESS 普通回显 | 85.67 → 87.99 | 69.96 → 70.86 |
| Trojan 回显 | 90.11 → 89.50 | 75.67 → 73.27 |

混合负载下，musl 有 9/9 轮 CPU 时间下降，中位数下降 34.7%。glibc 有 7/9 轮下降，中位数下降 4.6%。受益最明显的是 musl 的 Vision End 上行和 XUDP 回包。这组权重只代表下面列出的测试流量。公网速度、整机 CPU 和生产内存取决于实际负载。

## 复测与限制

- Debian 12、Linux x86-64-v3，两种构建都使用 2 个 Tokio 工作线程。回环测试使用临时证书和本地模拟面板。服务端与负载程序分别绑定两组 CPU。CPU 时间按服务端线程的 schedstat 差值累计。连接建立与预热不计入传输时间。
- 完整一轮包含 sing-box 1.12.0 的 3 种 Vision 连接，每种先上传 48 MiB 再下载 48 MiB。XUDP 每组 24 个 1,200 B 回包，共 500 组。Trojan、VLESS 和 AnyTLS 各回显 32 MiB，VLESS Mux 使用 8 个子流，每流每轮 8 KiB，共 256 轮。测试逐字节校验载荷。
- 另与本次加入 End 优化前的本地构建交替对照。普通 TCP 和 TLS 1.2 的 Vision 上行 CPU 时间在 musl 下分别从 215.32、224.44 降至 71.77、75.36 ms，在 glibc 下从 81.83、82.29 降至 67.55、54.10 ms。已切到 Direct 的连接不会触发 End 读取优化。
- 对首轮较慢的场景追加 12 轮独立测试。glibc 的普通 Vision 下行加到 128 MiB 后，CPU 中位数从 144.29 降至 117.33 ms。Mux 回显加到 48 MiB 后从 311.30 降至 295.20 ms。两组未稳定重现首轮降速。
- 内层 TLS 1.3 单测 128 MiB 下载，glibc CPU 中位数从 106.77 增至 120.86 ms，吞吐从 398.60 到 399.25 MiB/s。musl CPU 从 107.16 降至 84.85 ms，吞吐从 376.85 到 403.90 MiB/s。各次波动较大，无法保证 Direct 下载有提升。
- 单独测 Trojan UDP 从 1 个到 256 个回环目标的进程 RSS 增量，3 轮中位数。每目标 1,200 B 时，musl 从 3,092 降至 344 KiB，glibc 从 3,488 降至 1,004 KiB。每目标 60,000 B 时分别从 17,876 降至 448 KiB、从 16,896 降至 264 KiB。同一测试中随后回传 24,000 个小包，glibc CPU 中位数从约 0.25 增至 0.28 秒。常规单连接测试的进程 RSS 中位数大多增加了数百 KiB。RSS 不包含所有内核套接字开销。
- 仓库中的 `tests/benchmark.py` 复测下方移植阶段的通用回显负载。上述分方向、分协议的数据来自额外的本地测试。

# Go 和 Rust 同机对照

以下为移植阶段的 GNU 动态链接构建数据。发布版另提供 x86-64-v3 的 glibc 和 musl 构建，文件大小、内存分配和吞吐可能不同。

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
