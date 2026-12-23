# 0.2.26

- 修复 Android 在已保存 NAS 的配对凭据不可用时隐藏首页操作按钮的问题。首页可直接重新配对，扫码和粘贴邀请链接均可用。
- 首页按当前状态提供连接、断开、初次配对及核心恢复入口。

# 0.2.25

- 子网路由可为每台设备分别授权网段，共享范围允许互相包含。旧配置自动迁移并保留原有权限。
- 客户端填写的网段与当前网络重叠时给出提示，建议改用设备级 /32。
- Windows 优先使用同网段的本地直连路由，并在本地路由消失时恢复隧道子网路由。启动时清理旧进程在专用隧道上留下的子网路由。
- NAS、Windows 和 Android 恢复匿名统计开关。以前保存的关闭选择和 `usage_stats.enabled: false` 重新生效。
- 更新安全模型、Android 签名和统计说明中的过时描述。

# 0.2.24

- NAS 启动时局域网尚未就绪，子网共享会自动重试并恢复，不再需要手动重新保存。
- 共享未生效时撤销一台设备，保留网段和其他设备的授权。
- 定期核对转发与隔离规则，被其他程序清除或局域网接口变化后自动补回；保存或关闭共享前也会先确认隔离规则。
- Linux 客户端位于相同网段时优先使用本地网络，离开后自动改走隧道；异常退出后重启不再因旧路由失败。
- 新增使用真实 iptables 与 WireGuard 的子网自动测试（`scripts/test-subnets.sh`）。

# 0.2.23

- 新增私有 IPv4 子网路由、按设备授权和转发计数。旧版未指定设备的共享需重新授权。
- 新增加入凭据轮换，受信任客户端重连时可通过 NKN 获取新凭据。请先升级客户端再轮换。
- 备用发现改用私有邻居与限时加密副本。更新 Go 依赖并收紧 Linux 配置权限。
- 改进 NAT 测量显示、校时恢复和备用通道 ICE 应答。

# 0.2.22

- 修复飞牛网页升级命令返回 0 却未升级的假成功；改用原生保数据升级任务，核验安装版本与运行版本。
- 修复“已是最新”与“新版本/请刷新”并存的显示问题，重启后识别活动任务。
- 旧版飞牛网页更新器需先通过飞牛应用中心手动安装 FPK 升至本修复版。

# 0.2.21

- NKN 在线时增加球面连接弧线和流动光点；背面隐藏、离线停显，保留减少动态效果支持。
- 连线仅为连接示意，DHT 继续独立展示。

# 0.2.20

- Windows 安装器及便携包随附经过哈希、官方签名检查的 WireGuard，缺少依赖时可离线安装。
- Windows 本地控制改用用户隔离命名管道，解决长路径限制，兼容正在运行的旧后台。
- 修复驱动出现但监听端口尚未就绪时提前连接的竞态。
- 配对增加限时、限次数重试；NAS 按需补发短期内已批准结果，匹配身份/地址/原请求、限频、过期清除，撤销立即失效。
- 新增丢包、长 Unicode 路径与真实 Windows 隧道回显测试。

# Changelog

## Unreleased

- Faster recovery: a path whose received-byte counter stands still for 55 s (two keepalives plus margin) is abandoned after 10 s of grace instead of waiting for the three-minute handshake freshness; silent relay streams are reopened. The daemon (Windows, Linux, NAS) watches its interface addresses and, like the Android app, nudges peers and refreshes candidates at once on a change; a host resuming from suspend re-checks its paths instead of declaring them dead.
- Windows client rewritten as a native Win32 app (walk): painted banner and buttons, white cards, tray icon (closing the window keeps the tunnel), single instance, no Microsoft Edge needed. Built with a go-winres manifest and icon.
- NAS dashboard shows the pairing link (`nknguard://pair/v1?...`) as text next to the QR code, with a copy button that falls back to selecting the text.
- Anonymous active-installation counts (24 h / 30 d / 90 d) from zero-fee NKN subscriptions to `nknguard.usage.*`, shown in the NAS dashboard, Windows client and Android app, on by default with a switch (`pkg/usagestats`, docs/USAGE_STATS.md).
- Built-in China NKN seed tried before the official seeds; dashboard wrong-password back-off; web password change removes the legacy `first-run.txt`.
- Android client (`android/`): QR/paste/link pairing with six-digit code, VpnService routing only the overlay, WireGuard (wireguard-go) direct path with NKN relay fallback, Keystore-wrapped keys, revocation display. The protocol core is the shared Go code (`internal/mobile`).
- Owners answer revoked devices with a signed `ERROR NOT_AUTHORIZED` so clients can show that their approval is gone.
- Pairing approval is persisted before the join secret is sent and rolled back if it cannot be delivered.
- Userspace WireGuard data plane (`pkg/wireguard/userspace`) and v1 wire-format test vectors (`internal/vectors`).

- Re-license NKNGuard contributions from this revision onward under AGPL-3.0-only, preserving the original Apache-2.0 attribution and license text for incorporated material.

## v0.1.0-dev (unreleased)

First extraction from NasSimHub's networking code.

- Device root identity (Ed25519) separate from WireGuard and NKN keys; 0600 keystore.
- Versioned, signed control envelopes with replay protection and size/rate limits.
- Signed peer records with TTL, sequence, and a join-secret membership proof.
- Discovery: private Kademlia DHT (`libp2pdht`), NKN topic rendezvous and static peers (`nknsdk`), `PEER_INFO` introductions.
- NAT: STUN client, candidate gathering, WireGuard-port inference, handshake-based hole punching.
- NKN relay fallback via a UDP↔session bridge, with automatic return to direct.
- Path selector with hysteresis; per-peer state machine; deterministic overlay IP allocation.
- ACL (default deny, first match, tags).
- CLI: init, join, invite, leave, up/daemon, down, status, peers, reconnect, doctor, diagnostics export.
- Local Unix-socket API; systemd unit; CI for amd64/arm64.

Not yet validated on real networks.
