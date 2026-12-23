## NKNGuard 0.2.26 正式版

本次修复 Android 首页在缺少有效配对凭据时没有操作入口的问题。

- 已配对的 NAS 显示「连接」，连接后可在同一位置点「断开」。
- 已保存的 NAS 需要重新授权时，首页显示「重新配对」，可直接选择扫码或粘贴邀请链接。
- 首次使用显示「配对 NAS」。核心暂时无法响应时提供「重试启动」。

若手机无法读取原配对凭据，请在对应 NAS 的「配对与授权」生成新邀请，并核对两端验证码后批准。正常的 Android 覆盖升级沿用原签名和现有配对资料。

[下载与升级说明](https://github.com/Viper-Boss/nknguard/blob/v0.2.26/docs/UPDATES.md) · [Android 使用指南](https://github.com/Viper-Boss/nknguard/blob/v0.2.26/docs/ANDROID.md)
