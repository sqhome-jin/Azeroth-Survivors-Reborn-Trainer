# Azeroth Survivor Reborn Trainer for MacOS

适用于 Apple Silicon 的 macOS 修改器，用于 [Azeroth Survivors: Reborn](https://azreborn.com/) 和 Azeroth Survivors 单人局。
可查找角色、读取当前战斗属性，并分别应用目标值。

[English README](README.en.md)

| 平台 | 下载 |
| --- | --- |
| macOS Apple Silicon | [最新发布](https://github.com/sqhome-jin/Azeroth-Survivors-Reborn-Trainer/releases/latest) |

## 界面

当前源码版本是 **1.2.8**。属性页勾选要改的数值并设置目标；游戏页选择目标游戏并确认可执行文件和进程。状态、查找结果和日志中的文字均可选择复制。最新发布包不一定包含尚未发布的源码改动。

![属性页：勾选属性并设置目标值](docs/screenshots/stats-zh.png)

![游戏页：定位可执行文件并查看进程](docs/screenshots/game-zh.png)

## 支持的游戏版本

- **Azeroth Survivors: Reborn**：支持 **0.8.13**，以及 SHA-256 前 12 位为 `6e694918ecd1`、`5d717f80df5f`、`fc52ce1ec9f8`、`82b2b36bb44d`、`ef6845c3703d` 和 `9c61e457d49e`（0.8.30）的构建。已知历史构建写入会校验完整 SHA-256，较新的匹配布局会通过完整指令、Guard 拓扑和内存键动态验证。
- **Azeroth Survivors**（`wenilla_rogue`）：通过原生重算修改战斗属性仅支持 SHA-256 前 12 位为 `0da44cc5b45c` 的游戏构建；其他构建不会调用未经验证的游戏原生函数。

**查找** 会分析所选游戏的可执行文件，在内存中定位当前角色和属性。两个游戏使用独立的查找与写入管线。

1.2.3 适配新 Reborn 构建的额外暴击加成函数和帧间加密属性，解码读取并按原加密格式写回，修复 `Player array unavailable` 和真实角色被误判的问题。只有找到角色及已验证属性后才提示成功。`6e694918ecd1` 使用独立验证的 Guard 布局：查找时过滤旧栈帧和 Guard 的影子副本，应用时暂停游戏线程并调用游戏自己的 Guard 重封。若发现进程已经被标记，修改器会拒绝继续写入，需重启游戏后再试；未验证的 Guard 仍拒绝写入。

`5d717f80df5f`、`fc52ce1ec9f8`、`82b2b36bb44d`、`ef6845c3703d` 和 `9c61e457d49e` 的写入依次执行 Guard 检查、属性写入、重封和隐藏；事务失败时会尝试暂停游戏进程并提示退出重启。每个构建都必须验证角色、加密属性和 Guard 布局。动态解码只有完整匹配生命周期拓扑、Session 偏移和密钥后才会启用写入。游戏升级或增益也可能改变已设置的属性值。完整对局的奖励结算需通过实际游戏验证。

## 可修改的属性

在 Reborn 0.8.13 和构建 `6e694918ecd1`、`5d717f80df5f`、`fc52ce1ec9f8`、`82b2b36bb44d`、`ef6845c3703d`、`9c61e457d49e` 上可以读取并写入：

| 属性 | 范围 |
| --- | --- |
| 伤害加成 | 0–9999% |
| 暴击率 | 8–100% |
| 暴击伤害 | 50–10049% |
| 移动速度加成 | 0–200% |
| 伤害减免 | 0–60% |
| 生命恢复加成 | 0–9999 |
| 经验获取加成 | 0–9999% |
| 拾取范围加成 | 0–9999% |
| 金币获取加成 | 0–9999% |
| 作用范围 | 0–1000% |
| 额外目标 | 0–32 |
| 幸运加成 | 0–9999% |

界面里还有冷却缩减、回响概率、当前生命值、最大生命值、本局金币和重掷次数。冷却、回响、生命值和金币仍按具体构建验证；`ef6845c3703d` 和 `9c61e457d49e` 已单独验证重掷次数。其他未验证项会显示为不可用。已验证的 Reborn 版本里，当前生命值跟随最大生命值。回响概率还需要这一局里已经生效的回响效果。

Azeroth Survivors 的已验证构建另有独立属性映射，包括冷却缩减、回响概率、生命值、本局金币和重掷次数；实际可用项以界面显示为准。战斗属性通过游戏的修正项和重算机制应用，游戏自身的上限仍然生效；升级或获得增益后，固定修正量可能使最终值发生变化。

## 使用方法

1. 下载 `Azeroth.Survivor.Reborn.Trainer.macos-arm64.zip`，解压后将 **Azeroth Survivor Reborn Trainer.app** 移到「应用程序」。
2. 启动所选游戏，再打开修改器。Reborn 使用官方启动器启动。
3. 在 **游戏** 页选择目标游戏，确认可执行文件；在属性页勾选要修改的属性，并设置目标值。
4. 进入一局后点击 **查找**。修改器会在内存中定位角色；在验证角色与属性映射后，对已勾选目标各写入一次。
5. 使用 **应用** 再次写入当前选中属性；使用 **读取** 仅刷新当前值，不写入。

如果 Reborn 提示“另一个程序修改了游戏的内存”，请先完全退出并重新启动游戏，再打开修改器开始新的一局。不要在已经出现该提示的进程中继续应用。

## 故障排查

打开 **诊断** 可复制游戏构建、进程、会话状态、各属性读数与目标值，以及最近日志。后台日志位于：

`~/Library/Application Support/Azeroth Survivor Reborn Trainer/reborn-rust.log`

活动日志上限约 10 KB，轮转到 `reborn-rust.previous.log`。若设置文件损坏，修改器会保留原文件并加载默认值。

```bash
tail -n 40 -f ~/Library/Application\ Support/Azeroth\ Survivor\ Reborn\ Trainer/reborn-rust.log
```

应用以 ad-hoc 方式签名，并带有 debugger entitlement，才能附加到游戏进程。首次启动后，可能需要在 **系统设置 → 隐私与安全性** 中批准，或在附加游戏时授权。若 Gatekeeper 拦截解压后的应用：

```bash
xattr -d com.apple.quarantine "/Applications/Azeroth Survivor Reborn Trainer.app"
```

默认游戏路径：

- Reborn：`~/Library/Application Support/Azeroth Survivors/AzerothSurvivorsGame`
- Azeroth Survivors：`/Applications/AzerothSurvivors-macos/AzerothSurvivors`

路径不同时，请使用 **定位…**。两个游戏的自定义路径分别保存。

侧栏可切换英文 / 简体中文，以及跟随系统、浅色、深色外观；选择会自动保存。

## 更新

启动时会检查 GitHub。若有新版本，可通过横幅打开发布页并下载新的 zip。

## 仓库说明

### 开发与发布

先按 [AGENTS.md](AGENTS.md#local-test-gate) 在本地验证并打包，将 `dist/` 中的 zip 交给用户手动测试。收到明确的“测试通过”确认后，才提交代码并推送到 `origin/main`；GitHub Actions 随后重新构建、测试并发布正式包。

- `src/`：Rust 后端（进程访问、查找/写入、设置、日志、C ABI）
- `macos/Trainer/`：SwiftUI 界面，可用 `./macos/build-app.sh` 打包
- `assets/`：图标与 logo
- `.github/workflows/release.yml`：在 `main` 上构建、测试、签名并发布 macOS zip

## 相关链接

- Windows 原版修改器：[nelbin4 / Azeroth-Survivors-Reborn-Trainer Releases](https://github.com/nelbin4/Azeroth-Survivors-Reborn-Trainer/releases)
- 许可证：[LICENSE](LICENSE)
