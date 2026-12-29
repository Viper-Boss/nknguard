## NKNGuard 0.2.27 正式版

本次修复飞牛应用中心升级时缺少安装确认导致的 10900 错误，并改进手机重连、子网授权和连接诊断。

### 如何升级

- **飞牛 NAS** 旧版若没有安装确认提示，请在飞牛应用中心手动上传与处理器匹配的 FPK，选择升级并保留数据。Intel 和 AMD 选 amd64，ARM 设备选 arm64。请勿先卸载。
- **新版管理面板** 自动下载并验证正式版更新包。点击「立即更新」后，若飞牛要求确认，请核对包指纹并在 3 分钟内确认。升级后会核对应用中心和实际运行版本。
- **Android** 使用原签名 APK 覆盖安装。新增凭据格式，升级后请勿降级或清除数据。
- **Windows** 提供 x86_64 安装程序和便携包。Linux 独立服务请使用 linux 对应架构的更新包。

### 使用变化

- 手机可选启动时自动连接，手动断开后不会自动抢连。读取凭据失败可以先重试。
- Android 支持从 NAS 授权列表选择子网，本地直连网段与授权网段完全相同时优先走本地。NAS 可复制授权并拦截过期页面提交。
- Windows 修复连接后仍显示寻找链路的问题。三端增加连接阶段、握手耗时和脱敏诊断。
- NAS 增加凭据轮换进度和 DHT 发现来源。中继连续失败时会延长重试间隔。
- 支持 NKN 的 NAS、Android 和 Windows 自动参与公开订阅统计，移除开关，旧版关闭设置不再生效。详见[统计说明](https://github.com/Viper-Boss/nknguard/blob/v0.2.27/docs/USAGE_STATS.md)。

[升级说明](https://github.com/Viper-Boss/nknguard/blob/v0.2.27/docs/UPDATES.md) · [子网授权](https://github.com/Viper-Boss/nknguard/blob/v0.2.27/docs/SUBNETS.md)
