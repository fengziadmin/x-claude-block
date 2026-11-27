# ClaudeLock

> 把你的 Claude 锁起来：当你出现网络波动时，让 Claude 的请求被阻断。

ClaudeLock 在本机运行一个出口校验代理。Claude 的请求只有从符合策略的网络出口发出时才放行；出口不符或无法确认时直接阻断（fail-closed）。默认只允许加拿大（`CA`）。

## 一句话安装

macOS（终端复制一行）：

```sh
curl -fsSL https://raw.githubusercontent.com/fengziadmin/x-claude-block/main/install.sh | sh
```

Windows 10 / 11（PowerShell 复制一行）：

```powershell
irm https://raw.githubusercontent.com/fengziadmin/x-claude-block/main/install.ps1 | iex
```

也可以先 `git clone` 仓库，再运行 `./install.sh` 或 `.\install.ps1`。需要 Python 3.9+。

给 Claude Code 的一句话提示词：

> 请运行 `curl -fsSL https://raw.githubusercontent.com/fengziadmin/x-claude-block/main/install.sh | sh` 安装 ClaudeLock，安装完成后运行 `claudelock status` 并确认状态为 `OK`。

安装脚本会自动完成：

- 安装 `claudelock` 命令；
- 配置 Claude Code 的代理和 `PreToolUse` hook；
- 安装登录自启，guard 开机自动运行；
- 启动 guard 并等待第一次出口校验；
- 把系统 HTTP/HTTPS 代理指向 `127.0.0.1:8787`（Claude Desktop 使用）。

macOS 在设置系统代理时会提示一次管理员密码。如果不想改系统代理，或只用 Claude Code：

```sh
# 已 clone 仓库
./install.sh --no-desktop
# 或直接用一行安装
curl -fsSL https://raw.githubusercontent.com/fengziadmin/x-claude-block/main/install.sh | sh -s -- --no-desktop
```

之后需要时再运行 `claudelock desktop on`。

`install.sh` 只负责把 `claudelock` 命令装好，并执行一次 `claudelock install`。以后升级、修复或重新配置，直接运行 `claudelock install`。

如果提示 `claudelock: command not found`：用 `~/.local/bin/claudelock`，或把 `~/.local/bin` 加入 PATH 后重开终端。

## 日常使用

- 打开 Claude Code 或 Claude Desktop 就能用；guard 已在后台运行。
- 看板：<http://127.0.0.1:8788/>
- 查看状态：`claudelock status`
- 查看/开关 Desktop 系统代理：`claudelock desktop status|on|off`
- 修复或更新：重新运行 `claudelock install`（会重启 guard）
- 临时停止 guard：`claudelock stop`；再次启动：`claudelock start`
- 卸载集成：`claudelock uninstall`（恢复系统代理、移除登录自启和 Claude Code 配置）

## 配置

配置文件（首次安装自动生成）：

- macOS：`~/.claudelock/config.json`
- Windows：`%USERPROFILE%\.claudelock\config.json`

默认只允许 `CA`。修改 `expected.countries` 后执行 `claudelock stop && claudelock start` 生效；`claudelock doctor` 可以查看当前出口、ASN、DNS 和每一项判定的原因。完整字段见 [`config/config.example.json`](config/config.example.json)。

## 常见问题

- **安装时要求管理员密码**：macOS 设置系统代理需要；用 `--no-desktop` 可跳过。
- **Claude Desktop 仍然直连**：`claudelock desktop status` 确认代理已指向 `127.0.0.1:8787`，然后完全退出并重启 Claude Desktop。仍不行可试 `open -a Claude --args --proxy-server=http://127.0.0.1:8787`。
- **当前网络不是默认的 CA**：安装仍会完成，但 Claude 会被阻断。连接正确的网络，或修改配置后重启 guard。
- **Windows 找不到 `claudelock`**：重新打开 PowerShell；脚本会把 `~/.local/bin` 加入用户 PATH。
