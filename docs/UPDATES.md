# 安装包与升级

## 下载位置

安装包在 GitHub 仓库右侧的 **Releases**；Packages 用于容器等包分发，不是 APK / FPK 下载区。安卓、Windows 安装器、Windows 便携包、飞牛 x86_64 与 ARM64 FPK 分别提供。

Android 维护者发布包保持原有签名，版本号递增，可覆盖升级原来的 `io.github.viperboss.nknguard.debug` 客户端。不要用 Actions 临时签名调试包覆盖安装。

## NAS

1. 打开后台 **系统更新 → 检查更新**。
2. 默认自动下载并验证匹配的正式版。显示「已准备好」后点「立即更新」。若飞牛提示确认，请核对安装包指纹并在 3 分钟内确认。旧版遇到 10900 且没有确认入口时，请在飞牛应用中心手动上传同架构 FPK 并选择升级，保留应用数据。
3. 如需手动上传，请在发布页下载与处理器、安装方式相符的 `NKNGuard-NAS-Update-…zip`。
   - 数据盘上的独立服务使用 `linux-amd64` 或 `linux-arm64`。
   - 应用中心 FPK 安装使用 `fnos-amd64` 或 `fnos-arm64`。
4. 选择更新包，点击 **上传并更新**。仅在你确认后开始；安装时连接会短暂断开。
5. 更新完成后刷新。原有管理密码、设备密钥、配对、虚拟 IP 与配置保持不变。

更新包包含发布目录、Ed25519 签名及对应程序 / FPK，上传后验证签名、版本、大小、SHA256 和处理器架构。拒绝旧版本、损坏包、其他架构、路径穿越和额外文件。独立服务使用单独的更新进程，启动验证失败时恢复旧程序；成功后仅保留一份 `.previous` 程序作为备份。FPK 交给飞牛应用中心升级，应用中心还可直接导入 FPK。

NAS 更新只支持现有 `nknguard.service` 独立服务与标准应用中心安装，其他自行定制的服务请使用自己的安装管理器。首次从没有“系统更新”按钮的旧版升级，需要先通过原部署方式更新一次程序。

启用自动下载后，服务启动约 1 至 1.5 分钟后首次检查 GitHub，随后约每 6 小时检查一次，失败后约半小时重试。已验证的更新包会保存在本机等待确认，不会自动安装。系统更新不创建新身份。

## Android

在 **应用更新** 点击 **检查更新**，发现新版后选择下载；也可选择本地 APK。安装前核对版本、包名与当前签名，在线下载还核对已签名发布目录中的摘要。首次安装更新时，Android 会要求允许 NKNGuard 安装应用，再点击 **安装已下载更新**。安装本身由系统窗口确认。

## Windows

在 **应用更新 → 检查更新** 查看新版本并打开发布页，下载 Windows 安装器。在托盘菜单中退出 NKNGuard 后启动安装器，可覆盖升级。配对状态保存在用户资料目录，不会因覆盖安装被重建。0.2.20 起 Windows 安装器随附官方 WireGuard，缺少时请求管理员授权并离线安装；便携包请完整解压、保留 deps 目录，使用客户端“安装 WireGuard”按钮。已有依赖不会被强制替换，卸载 NKNGuard 也不卸载共享的 WireGuard。

## 维护者发布流程

本地试用无需创建标签或草稿。准备 Python 3.11+、cryptography 40+、Android SDK 的 aapt 和 apksigner。把两种架构的 Linux 程序、飞牛 FPK、Windows 安装器和便携包、UNSIGNED-NKNGuard-Android-preview.apk 放在同一输入目录。输出目录必须尚不存在。下面的操作只读取本地文件。

```sh
python3 -I packaging/finalize-release.py "$TAG" --source "$INPUT" --work "$OUTPUT" \
  --previous-apk "$PREVIOUS_APK" --apk-signer "$SIGNER_SCRIPT" --key "$CATALOGUE_KEY"
python3 -I packaging/finalize-release.py "$TAG" --action verify --work "$OUTPUT" --previous-apk "$PREVIOUS_APK"
NKG_TEST_RELEASE_DIR="$OUTPUT" go test -count=1 -run TestLocalUpgradeMatrix ./pkg/releaseupdate
python3 -I packaging/test_finalize.py
```

也可用 `--signed-apk` 代替签名脚本。准备阶段核对 APK 签名证书、版本码递增、包名和签名前后的有效内容，再签署目录。验收要求 14 个成品与目录、签名和摘要一致。升级矩阵调用实际更新器，覆盖不同起始版本、架构错配、同版和降级拒绝。它不启动实际系统服务。

备份恢复演练应在隔离设备上用受保护的备份重签候选包，并以上一版 APK 和更新器内置公钥核对。不要把私钥、密码、签名目录或登录令牌复制进仓库、普通 CI 或成品目录。

获得发布授权后再创建标签或 `release/v…` 分支。工作流会创建草稿。上传前核对构建提交与试用结果。将上面的 `--action verify` 改为 `--action upload-draft` 只上传到指定草稿，并重新下载比对全部文件。用 `--action verify-draft` 可单独核对。单独执行 `--action publish --confirm-tag "$TAG"` 才会在再次核对通过后公开该草稿。带预发布后缀的版本标为预发布。Windows 安装器当前由发布目录校验，仍未加 Authenticode 签名。

FPK 需要飞牛应用中心支持的数据卷。请保留已有数据，不要为了安装格式化大盘。构建校验和独立服务测试不能代替所有机型的应用中心实机验收。


## 飞牛 0.2.22 升级修复

0.2.19—0.2.21 的网页更新器在部分 fnOS 上会把 CLI 的“已安装，未执行升级”误判为成功。请先从飞牛自带应用中心手动安装 0.2.22 对应架构 FPK，无需卸载或重建配对。新版改用本机应用中心保数据升级任务，并同时核验安装清单和运行进程版本；接口不可用时拒绝自动升级并保留手动入口。
