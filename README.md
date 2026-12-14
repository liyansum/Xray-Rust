# XrayR Rust

这是 [liyansum/Xray](https://github.com/liyansum/Xray/tree/eb7575ecfa3dcf7877c5450894abdd3c59a4e7c1) 定制服务端的 Rust 移植。目标为 Linux 上的 NewV2board / V2board Trojan 节点。一个 TCP+TLS 监听端口同时接收 Trojan、VLESS 和 AnyTLS，使用面板的同一份 UUID。服务端没有 Go 进程或 Go 动态库依赖。底层密码运算使用 AWS-LC 的原生代码。

[兼容范围和迁移差异](COMPATIBILITY.md) · [性能与复测方法](PERFORMANCE.md) · [无密钥配置示例](examples/config.yml) · [许可证](LICENSE)

## v1.1.0 升级说明

沿用现有配置和附件名。Vision TCP 收到完整上行 End 后恢复普通 TLS 读取，保留外层加密。XUDP 小回帧缓冲按线程复用。直连 TCP 首先尝试一个地址，每隔 250 毫秒可增加一次尝试，最多同时连接三个地址。默认双栈顺序为 IPv4、IPv4、IPv6，重复到候选耗尽。

升级前请核对 [直连地址选择和单向超时](COMPATIBILITY.md#直连地址选择和单向超时)。`UplinkOnly` 和 `DownlinkOnly` 的正值按空闲时间计，显式零值继续立即结束另一方向。

## 下载和更新

[最新稳定版](https://github.com/liyansum/Xray-Rust/releases/latest) 提供两种 Linux x86-64-v3 构建，任选一种安装为 `XrayR`。两者共用三份分流文件。源码 ZIP 和 tar.gz 由 GitHub 根据发布标签生成。

| 附件 | 用途 |
| --- | --- |
| `XrayR-linux-amd64-v3-glibc` | glibc 动态链接。v1.1.0 需要 glibc 2.34 及以上和 `libgcc_s.so.1`，已在 Debian 12 测试 |
| `XrayR-linux-amd64-v3` | musl 静态链接，保留原附件名，无需安装 musl |
| `geoip.dat` | 国内 IP 分流数据 |
| `geosite.dat` | 域名分类数据 |
| `route.json` | 分流规则，依赖现有出站配置中的 `block` 和 `cloudflare-warp` 标记 |

从原版迁移时，在 `update.sh` 的 `update_xrayr()` 函数中找到 `local repo=...` 这一行。根据需要用下面的一行替换它。

**glibc**

```bash
local repo=liyansum/Xray-Rust binary_asset=XrayR-linux-amd64-v3-glibc
```

**musl**

```bash
local repo=liyansum/Xray-Rust binary_asset=XrayR-linux-amd64-v3
```

保留 API 地址末尾的 `/releases/latest` 可跟随最新稳定版。要固定程序和分流文件的版本，将其改成 `/releases/tags/v1.1.0`。更新脚本按 GitHub Releases API 的 `digest` 校验 SHA-256，同一版本号下也可以切换构建。更新前备份本地修改过的规则文件。文件有变化时脚本会重启服务。发布附件不包含面板密钥、出站密码或证书。

v1.1.0 的三份分流文件与 Rust v1.0.0 一致，沿用 [Go 版 v1.0.0](https://github.com/liyansum/Xray/releases/tag/v1.0.0) 的同名附件。`geoip.dat` 来源为 [XTLS 中国大陆分类](https://github.com/XTLS/Xray-rules-dat/blob/81699d2031ed1d694bb9c68df5be0d3d63cebb30/geoip/dat/cn.dat)，IP 地理位置数据由 [IPinfo Lite](https://ipinfo.io/lite) 提供，采用 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 许可。源码采用 MPL-2.0。

## 构建与启动

当前验证环境为 Linux x86-64、Rust 1.100.1，构建需要 C 编译器、CMake、make 和 Cargo。默认构建目标使用系统 libc。执行以下命令会生成 `dist/XrayR` 和 SHA-256 校验文件。

```sh
./build.sh
(cd dist && sha256sum -c XrayR.sha256)
dist/XrayR version
```

构建与 GitHub Release 相同的静态版本需要 x86-64-v3 CPU 和 `musl-gcc`，Debian 可安装 `musl-tools`。相比通用 x86-64 构建，v3 允许编译器使用 AVX2、BMI2 和 FMA 等指令。旧款处理器可用上面的默认构建方式。静态版运行时仍需系统提供可信 CA 证书，供 HTTPS 面板连接使用。

```sh
rustup target add x86_64-unknown-linux-musl
./build.sh --amd64-v3
(cd dist && sha256sum -c XrayR-linux-amd64-v3.sha256)
dist/XrayR-linux-amd64-v3 version
```

在 Debian 12 上构建与 v1.1.0 发布版相同目标的 glibc 版本时，执行以下命令。使用更新的系统构建时，生成的程序可能要求更高版本的 glibc。

```sh
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release --locked --target x86_64-unknown-linux-gnu
install -Dm755 target/x86_64-unknown-linux-gnu/release/XrayR dist/XrayR-linux-amd64-v3-glibc
dist/XrayR-linux-amd64-v3-glibc version
```

保留已有配置路径的部署可以直接检查配置。检查成功后，再以同样的配置启动服务。运行时会连接面板、获取节点端口和用户，并上报流量及在线设备。不要让新旧服务争用同一端口。

```sh
dist/XrayR -c /etc/XrayR/config.yml --check
dist/XrayR -c /etc/XrayR/config.yml
```

离线检查时，可将已有部署配置复制到本地 `XrayR/`。以下命令把 YAML 中 `/etc/XrayR/` 下的 JSON 和规则引用映射到本地副本，并使用同目录的地理数据。检查过程不会连接面板、发起 DNS 请求或监听端口。

```sh
dist/XrayR -c XrayR/config.yml --asset-dir XrayR --check --skip-cert
```

- `--skip-cert` 只对离线检查生效。运行时 `CertMode: file` 必须有可读、匹配的证书链和私钥。
- `--asset-dir` 也可用于运行。它只重映射规则、DNS、出站等资源，证书和日志的绝对路径仍以配置为准。相对资源路径以 YAML 所在目录为基准。
- `--check` 检查配置结构、规则、依赖的数据类别、出站标记和本地证书。端口冲突、面板返回值、DNS 可用性、回落和出站服务的连通性需要在运行时验证。
- 初始部署建议使用 `Log.Level: warning` 并指定可写日志路径。设置 `none` 会关闭运行日志。访问日志包含来源和目标，需按需开启。不要把面板令牌、出站密码、证书或生产配置提交到仓库。

## 更新与关闭

- 按 `UpdatePeriodic` 定期同步节点、用户和计量。面板 ETag 在成功应用后提交。配置失败时保留原监听，用户同步独立运行。
- 每 3 秒检查证书及密钥文件，更新失败保留旧版本。每 2 秒检查主 YAML 的修改时间和长度。同一份改动反复失败时，重试等待时间从 2 秒逐次翻倍，最长 30 秒，到期后在下一次检查时重试。新的文件变更和手动重载不受上次退避限制。手动重载用 `SIGHUP`，只改 JSON 或 dat 文件时需要此信号。新配置会先解析、检查面板并准备监听，再切换。成功全量重载会关闭旧连接，日志输出路径或级别变更要重启。
- 全量重载时，旧节点尝试最后一次上报。面板地址和 NodeID 唯一匹配时，新节点接收仍未确认的流量和待报 IP，在下一轮或退出时补报。关闭流量上报时不转交流量。设备计数由新节点重新向面板获取。
- 收到 `SIGTERM`、`SIGINT` 或发现节点异常结束时，仍运行的节点各有最多 5 秒用于最后上报。未确认的增量只保存在内存中，无法跨进程重启保留。

## 测试

Rust 核心测试无需外部服务。可选的分流测试需要在 `XrayR/` 下自行准备配置副本和发布版分流文件，测试只做离线匹配。

```sh
cargo test --locked
[ ! -f XrayR/config.yml ] || cargo test --locked -- --include-ignored
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

独立协议测试使用 Python 3.11+ 和 OpenSSL 命令，自动生成临时证书，UniProxy、TCP/UDP 回显、DNS 和 Shadowsocks 都运行在回环地址。AES-128-GCM 验证需要 Python 的 cryptography 包，也可传入 `--skip-ss` 单独跳过。sing-box 只用于实测客户端互通。多地址回归用例还需要本机的 IPv6 回环地址 `::1`。`--long` 另测暂停读取超过 5 秒的下载和持续 62 秒的 UDP 回包。

```sh
python3 -m pip install --target .reference/python cryptography
PYTHONPATH=.reference/python python3 tests/loopback.py dist/XrayR
python3 tests/lifecycle.py dist/XrayR
python3 tests/regressions.py dist/XrayR --long
python3 tests/sing_client.py dist/XrayR --client /path/to/sing-box
```

客户端互通测试使用 sing-box 1.12.0。若需要重建测试客户端，可用如下命令，服务端构建无需执行。

```sh
mkdir -p target/tools
GOBIN="$PWD/target/tools" go install github.com/sagernet/sing-box/cmd/sing-box@v1.12.0
python3 tests/sing_client.py dist/XrayR
```

## 代码位置

| 文件 | 职责 |
| --- | --- |
| `config.rs`、`main.rs`、`runtime.rs` | 配置、日志、监听和重载 |
| `panel.rs`、`users.rs` | UniProxy、凭据、设备和流量 |
| `tls.rs`、`inbound.rs`、`fallback.rs` | TLS、同端口分派和回落 |
| `address.rs`、`vision.rs`、`mux.rs` | 地址格式、Vision、Mux、AnyTLS |
| `relay.rs`、`udp.rs` | TCP、Linux splice、数据报与 XUDP 关联 |
| `route.rs`、`matcher.rs`、`dns.rs`、`sniff.rs` | 出站、路由、地理数据、DNS 和协议识别 |

所有服务端模块在 `src/`。测试用的 Go 参考程序和 sing-box 客户端无需随服务端部署。
