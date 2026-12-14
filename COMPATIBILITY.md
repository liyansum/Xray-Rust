# 兼容性与取舍

基线为 `liyansum/Xray` 的 `eb7575ecfa3dcf7877c5450894abdd3c59a4e7c1`。移植范围以 NewV2board 的同端口三协议配置为基准。下表将协议功能、可观察差异和已验证范围分开说明。

## 当前配置的处理

| 配置或能力 | Rust 版行为与验证 |
| --- | --- |
| NewV2board / V2board | 继续配置 `NodeType: Trojan`。支持多个节点、同一进程连接多个面板。各节点分别维护认证表、设备、计量和路由策略。单节点测试已通过，多面板同时生产运行未实测。 |
| 面板协议 | 使用 `/api/v1/server/UniProxy/` 下的 config、user、alivelist、push、alive。支持旧版 `alive_ip` 和独立设备接口。用户列表返回 304 时仍刷新新版设备数。接口在本地模拟面板验证。 |
| 同端口认证 | Trojan 使用面板下发的原始 UUID 字符串，VLESS 使用 UUID 的 16 字节值，AnyTLS 使用原字符串的 SHA-256。保留大小写对字符串凭据的影响。按二进制 UUID 拒绝重复账号。 |
| Trojan | TLS 上的 TCP 与 UDP 均已通过线格式和 sing-box 实测。`CertMode: none` 仅接收明文 Trojan。 |
| VLESS | 空 flow 和 `xtls-rprx-vision` 的 TCP/UDP、普通 Mux、XUDP。兼容 `xtls-rprx-vision-udp443`。不单独禁止 UDP/443。Vision 要求外层 TLS 1.3，Vision Mux 仅允许 UDP。 |
| Vision 转发 | 按 TLS 记录及 ServerHello 扩展判断，完整 Application Data 边界后可切换直传。上行完整收到 End 后，在外层 TLS 记录边界恢复 rustls 批量读取，继续解密外层 TLS。Direct 和另一个方向的处理不变。直连 TCP 在 Linux 尝试双向 splice，其他出站保留协议封装。已测分片、合并到达、直传后数据一致性及真实内层 TLS。未用系统调用跟踪证明每个方向都命中 splice。 |
| AnyTLS | v1/v2、会话多流、协商、v2 SYNACK 和心跳、最大 65535 字节 PSH，UoT v2 的 connect 和非 connect 模式。已通过独立报文测试及 sing-box 客户端测试。 |
| DNS | 支持普通 UDP/TCP、IP 或指定端口、localhost、简单静态 hosts 和域名选服。支持面板 dns 路由。已用本地临时 DNS 服务验证。部署时原文件中的 127.0.0.1 仍需有 DNS 服务监听。 |
| 路由 | 依次匹配 field 规则，支持 AsIs、IPIfNonMatch、IPOnDemand。支持域名子串、full、domain、regexp、geosite、IP/CIDR、geoip、端口范围、来源、协议、入站标记和 TCP/UDP。未命中使用节点自己的 Freedom 出站。 |
| 当前 9 条规则 | 离线测试已断言审计、BitTorrent、私网、Netflix、Disney、其他媒体、AI、TikTok、国内 IP 及未命中直连。直接读取原 `geoip.dat` 的 CN 类别。`geosite.dat` 当前没有被这些规则引用。 |
| 自定义出站 | 支持 freedom/direct、blackhole/block、单服务器 Shadowsocks。已用独立 AES-128-GCM 服务端验证域名分流后的 TCP、UDP 加解密。没有访问生产中转服务。原文件的两个 Freedom 标记均能加载，当前 9 条规则没有直接选择它们。 |
| 协议识别 | 可识别 HTTP Host、TLS ClientHello SNI、QUIC Initial SNI、BitTorrent 握手及部分 UDP 特征。HTTP/TLS/QUIC 可覆盖目标。`DisableSniffing` 关闭识别。已测 QUIC v1/v2 构造报文，未实测浏览器 HTTP/3 全链路。 |
| 回落 | 未认证连接按 SNI、ALPN、HTTP path 选择目标，保留首批字节。支持端口、TCP 地址和文件系统 Unix socket。两类连接的建立时限均使用 `Handshake`。PROXY v1/v2 收发与路径选择已有回环测试。认证成功后协议错误不会再向回落目标转发认证头。 |
| 设备与流量 | `DeviceLimit: 0` 表示使用面板值。设备操作按用户加锁。有效载荷按 UID 和方向计量，push 失败把本次增量加回，alive 失败保留待报 IP。遵循 `DeviceOnlineMinTraffic` 的十进制 kB 门槛。`DisableUploadTraffic` 单独关闭流量推送。 |
| 旧兼容项 | `EnableVless` 不控制同端口识别。`SpeedLimit`、自动限速及 `DisableIVCheck` 不改变当前三协议数据路径。文件证书的实际名称由证书确定，`CertDomain` 不申请证书。 |

## 已确认移除

| 移除内容 | 对现有部署的影响 |
| --- | --- |
| SSPanel、PMPanel、ProxyPanel、V2RaySocks、GoV2Panel、BunPanel | 当前面板使用 NewV2board，配置不变。其他面板类型会被拒绝。 |
| 托管 Shadowsocks / Shadowsocks 2022 入站 | 无法从面板创建 SS 服务端节点。用于分流的 Shadowsocks 出站继续保留。 |
| 自定义 SOCKS、HTTP、Mixed、Trojan、Shadowsocks 等入站，SOCKS 出站 | `InboundConfigPath` 须留空。旧目录中的 `custom_inbound.json` 不会加载。不会额外监听 1080。 |
| DoH、DoQ | 仅使用普通 DNS，现有 127.0.0.1 可继续使用。不支持的上游 URL 在加载时失败。 |
| Redis 全局设备限制 | 拒绝 `GlobalDeviceLimitConfig.Enable: true`。面板设备基线和节点内原子准入仍然工作，各节点之间依赖面板更新周期。 |
| uTLS 客户端指纹 | 原版 uTLS 用于发起特定出站 TLS 握手。当前 Freedom 和裸 Shadowsocks 出站不使用该能力。面板 HTTPS 由 reqwest/rustls 发起。 |
| OCSP 装订 | 已移除。服务端不获取 OCSP 响应，也没有外部响应文件选项。文件证书及密钥热更仍可用。 |

## TLS 与外部可观察差异

- 服务端从 Go crypto/tls 切换为 rustls + AWS-LC。保留 TLS 1.2/1.3、ALPN 顺序 h2 和 http/1.1、会话恢复与关闭开关。测试确认密码提供方的首选组为 X25519MLKEM768。客户端是否实际采用混合密钥交换取决于协商。没有测量部署证书下的公网 TLS 指纹。
- 密码套件和密钥组偏好、ServerHello 扩展、票据格式与有效期、记录分块、警报和断开时序可能改变。TLS 1.3 配置为发送一张票据。替换证书后旧票据不保证能恢复。无法保证与原 Go 服务被动观测结果一致。
- `RejectUnknownSni` 使用证书 SAN 及标准通配符规则。只有 CN 的旧证书、缺失 SNI 或错误 SNI 可能比原版更早被拒绝。回落 SNI 接受精确名称和有标签边界的子域，原版子串包含匹配容易选错站点。路径选择依据首批 HTTP 数据，跨多次发送的路径可能走默认回落。
- 认证检测只对完整凭据查表。对可能分片的二进制头，Rust 版会按公开报文形态等待更多字节。极短的未知二进制请求可能等到握手超时。过早切分且首段全部可打印的 AnyTLS 哈希可能进入回落。匹配失败的连接不会收到三协议专属答复。
- 普通 VLESS 与 Trojan 代理 HTTPS 仍有双层 TLS 的流量特征。Vision 随机填充、首包分块和切换时机、AnyTLS 多路复用帧合并和有界队列都会影响包长和时序。合成测试已验证直传切换。真实 sing-box 1.12.0 测试中，内层 TLS 直接关闭底层 socket 时，Go、Rust 两端的目标回显服务均曾记录末尾记录校验错误。应用数据核对成功，正常发送 TLS 关闭通知的测试两版均通过。

## 重写时的行为改动及边界

1. 用户列表先完整验证再一次发布。缺失、null、重复 ID 或重复 UUID 不替换旧表。显式空数组撤销全部用户。撤销、换 UUID 或设备策略改变时取消旧账号的活动连接，避免旧复用会话继续打开新流。
2. 按仍存活连接跟踪在线 IP，避免长连接跨周期后不再计入。上周期已见 IP 和本地仍活跃设备共同影响准入。面板计数延迟时，释放设备名额可能滞后一个上报周期。上报成功后响应丢失仍可能重复累计，进程异常退出也可能损失未报增量。未加入磁盘队列。
3. 跳过空白本地审计规则，避免空正则匹配所有目标。不支持的路由或出站字段、无效配置、未知出站标记会使加载失败。DNS 解析失败或强制地址族无可用地址时，该请求结束。不会改为绕过当前出站策略。
4. TCP 每方向从 4 KiB 缓冲起步，按流量增长，`BufferSize` 作为调整上限，范围 4 到 64 KiB，单次最多 65535 字节。AnyTLS 和 VLESS Mux 的每条子流上行最多排队 4 帧。队列满后，读循环最多等待 2 秒，超时仅终止该子流。短时等待仍可能影响同会话其他流。AnyTLS 收到 FIN 后，子流不再发送新响应。TCP 子流停止读取无法交付的回包，按序写完已接收的上行数据后释放目标连接，无需等待 `DownlinkOnly`。整个会话关闭仍会取消子流。共享下行队列最多 8 帧。共享写入期间按 TLS 底层套接字写入进度刷新 `ConnIdle`，没有整批数据 5 秒的绝对截止时间。已完整读取且能归属到子流的地址、报文类型等错误仅关闭该子流。无法确定帧边界、共享连接写失败或持续无进展仍会结束整个会话。与 Go 的同步 pipe、缓冲池和写入调度有差别。
5. UDP 按目标复用已连接套接字，每组最多保留 256 个目标，收发均刷新活跃时间。每个参与接收的工作线程复用 64 KiB 接收区，最多缓存 32 个 2 KiB 的小包缓冲。XUDP 回帧另设线程本地缓冲池，按整帧大小取用，每线程最多留 8 个 2 KiB 缓冲。扩大后的合并缓冲不保留。每组回包队列最多 64 包，单个目标最多占 32 包。队列满时按等待顺序分配空位，暂停读包。持续拥塞仍可能导致内核丢包。建立新目标时清理空闲超过 60 秒的目标。面板审计或路由明确拒绝的结果按有效目标和协议缓存 1 秒，每组最多 32 项，策略变化时清空。该缓存不保存 DNS 和网络错误。不同目标可能使用不同的源端口。非零 GlobalID 的 XUDP 按服务节点、用户版本和来源 IP 隔离，断开后保留 60 秒。UDP 无特殊 443 限制。超出单个 Initial 数据报的 QUIC ClientHello 可能无法提取域名，此时按原目标处理。
6. 保留本次配置需要的 JSON 子集。没有复刻完整 Xray-core 的 DNS 回退策略、FakeDNS、任意外部地理数据引用、复杂路由条件、负载均衡、自定义传输、安全封装、Freedom 分片与重定向、黑洞 HTTP 响应等。IPOnDemand 会提前解析。默认规则中的普通域名仍按子串匹配。未使用的 YAML 兼容字段可能被忽略，不能用 `--check` 推断其他 Xray 功能也可用。
7. 主配置重载成功会结束旧会话。面板更新和证书更新不重启整个进程。初始启动要求所有配置节点准备成功。日志格式、启动参数的非核心别名、退出与错误提示和 Go 版不同。v1.1.0 提供 Linux x86-64-v3 的 musl 静态和 glibc 动态构建。默认运行 `./build.sh` 的 GNU 版本依赖系统 libc、libm 和 libgcc_s。

## 直连地址选择和单向超时

- 直连地址先按出站策略和源地址过滤、去重。双栈默认优先 IPv4，显式 IPv6 优先策略反向选择，单地址族限制继续生效。直连 TCP 每两个首选族地址穿插一个另一族地址，任一族耗尽后按顺序尝试剩余地址。立即拨首地址，每等 250 毫秒仍未连上就再拨一个，单次请求最多同时尝试 3 个地址。某次明确失败或超过 5 秒就立即补位，首个成功者接收业务数据，取消其他尝试。整次路由和拨号仍受 `ConnIdle` 限制。慢连接可能产生额外的 TCP 握手。
- UDP 直连按同一优先级依次尝试本地绑定和连接。只有这些步骤明确失败才换地址。UDP 连接成功不能证明远端会响应，发送后不重放数据报。Shadowsocks 出站继续由中转处理目标地址。
- Rust 省略 `ConnIdle` 时使用 300 秒，Go 基线默认 30 秒。建议显式指定。普通 TCP 和回落的 `UplinkOnly` 默认 2 秒，用于下行结束后剩余的上行。`DownlinkOnly` 默认 4 秒，用于上行结束后剩余的下行。显式设为 0 会立即结束另一方向。正数按剩余方向连续空闲计时，转发有进展会刷新。已发布的 v1.0.0 对正数使用固定总时限。
- 加载本地规则时，配置了规则路径且启用规则的节点要求文件可读、非空规则可编译。失败时拒绝本次加载。文件证书模式须显式配置，省略证书配置不会自动启动明文服务。

## 切换前需要核对

在目标机运行不带 `--skip-cert` 的检查，确认本地 DNS、回落目标和 Shadowsocks 中转可用。使用独立测试节点核对面板的实际字段、设备限制、流量方向和五类媒体分流。保留旧程序和配置以便回切。测试使用本地模拟面板和临时证书，未使用生产面板和中转服务。
