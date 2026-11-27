# ClaudeLock

> **把你的 Claude 锁起来：当你出现网络波动时，让 Claude 的请求被阻断。**

ClaudeLock 是一个本地出口锁。它在 Claude 每次外发前检查真实公网出口，只有出口符合策略才放行；出口不符、探测失败或无法确认时一律阻断（fail-closed）。默认只允许加拿大（`CA`）出口。

- **Claude Code**：安装插件，通过 `start` / `launch` 使用。
- **Claude Desktop**：不需要插件，先启动同一个 guard，再把系统代理指向它。

## 安装 Claude Code 插件

先安装 Claude Code 2.1.332 或更新版本，以及 Python 3.9 或更新版本。在终端执行与你的系统对应的一条命令。

**macOS**

```sh
claude plugin install claudelock --marketplace fengziadmin/x-claude-block --config python=python3
```

**Windows 10 / 11**（PowerShell，需能运行 `python.exe` 和原生 `claude.exe`）

```powershell
claude plugin install claudelock --marketplace fengziadmin/x-claude-block --config python=python.exe
```

> 只用 Claude Desktop 可以跳过这一节，直接看「在 Claude Desktop 中使用」。

## 在 Claude Code 中运行

最短路径：`/claudelock:setup` 拿两条命令 → 第一条 `start` 启动 guard → 在项目目录运行第二条 `launch`。之后每次开新会话只重复 `launch`。

### 1. 先取得本机的两条命令

安装后**新开**一个 Claude Code 会话（插件在会话启动时加载），输入：

```text
/claudelock:setup
```

它会给出两条带**本机插件绝对路径**的命令。macOS 上类似：

```sh
python3 -I "/Users/你/.claude/plugins/cache/claudelock-tools/claudelock/1.1.0/entry.py" start
python3 -I "/Users/你/.claude/plugins/cache/claudelock-tools/claudelock/1.1.0/entry.py" launch
```

Windows PowerShell 上类似：

```powershell
python.exe -I "$env:USERPROFILE\.claude\plugins\cache\claudelock-tools\claudelock\1.1.0\entry.py" start
python.exe -I "$env:USERPROFILE\.claude\plugins\cache\claudelock-tools\claudelock\1.1.0\entry.py" launch
```

说明：

- 以 `/claudelock:setup` 实际输出的路径和版本号为准，不要照抄示例里的 `1.1.0`。
- 普通终端里没有 `CLAUDE_PLUGIN_ROOT` 这个变量。命令中必须是一条真实绝对路径，不能把 `${CLAUDE_PLUGIN_ROOT}` 原样粘贴进去。
- 路径含空格时保留 setup 输出里的双引号；PowerShell 若 `python.exe` 不在 PATH，用 `& "C:\完整路径\python.exe" -I "...\entry.py" start` 的形式。

### 2. 启动 guard（第一条命令）

在普通终端（不是 Claude Code 会话里）运行 `start`，目录不限。首次运行会创建 `~/.claudelock/`（Windows 为 `%USERPROFILE%\.claudelock\`），然后：

- 在后台启动 guard：本地代理 `127.0.0.1:8787`，看板 `http://127.0.0.1:8788/`；
- 立即做第一次出口校验，**等结果出来才返回**（正常 2–6 秒，最慢约 12 秒）；
- 通过时打印 `当前网络已通过锁定校验`，不通过时打印具体原因。

通过时的输出类似：

```text
ClaudeLock 已启动（pid 12345）
  代理:      http://127.0.0.1:8787
  控制台:    http://127.0.0.1:8788
  配置文件:  /Users/你/.claudelock/config.json
  控制令牌:  /Users/你/.claudelock/control.token
  日志:      /Users/你/.claudelock/guard.log
  停止:      在同一路径把 start 换成 stop
  当前网络已通过锁定校验：网络身份符合锁定配置：… / CA / AS812
  下一步：Claude Code 在项目目录运行 launch；Claude Desktop 把系统代理设为 http://127.0.0.1:8787。
```

要点：

- `start` 返回后 guard 继续在后台运行；**关掉这个终端也不会停**。
- guard 是当前用户全局一份，不是每个项目一份。已经在跑时再执行 `start` 只会提示「已在运行」。
- 如果显示「当前网络不满足锁定策略」，`launch` 会拒绝启动 Claude；先修网络，或改配置后 `stop` 再 `start`。
- 如果显示「首次出口校验尚未完成」，等几秒后用 `status` 确认变成 `OK`，再 `launch`。

### 3. 启动受保护的 Claude Code（第二条命令）

在**你的项目目录**运行 `launch`：

```sh
python3 -I "/Users/你/.claude/plugins/cache/.../entry.py" launch
```

它按顺序做三件事：

1. 请求 guard 的 `/health`；只要不是 `OK`（出口不符、首次校验中、暂停、guard 未启动）就**拒绝启动**，退出码 `2`；
2. 为子进程设置 `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY=http://127.0.0.1:8787` 和 `NO_PROXY=localhost,127.0.0.1,::1`；
3. 用这个环境启动原生 `claude`，当前目录就是你的项目目录。

macOS 上 `launch` 会用 `exec` 替换当前 shell：Claude 退出后你回到原来的终端，guard 仍在运行。Windows 上会等待 `claude.exe` 退出后返回。

之后每开一个新会话，**只重复第二条 `launch`**，不要重复 `start`。需要给 Claude 传参数时：

```sh
python3 -I "/Users/你/.claude/plugins/cache/.../entry.py" launch -- --resume
```

## 在 Claude Desktop 中使用

Claude Desktop 不是 Claude Code 插件宿主，**不能使用 `launch`，也不需要安装插件**。它走系统代理：启动同一个 guard，让 macOS / Windows 的系统 HTTP/HTTPS 代理指向 `127.0.0.1:8787`。

### 1. 准备 guard

已经装过 Claude Code 插件：直接运行 `/claudelock:setup` 给出的第一条 `start` 命令即可（不要运行 `launch`）。

只用 Desktop、没装 Claude Code 插件：克隆仓库后直接运行（不需要安装）：

```sh
git clone https://github.com/fengziadmin/x-claude-block.git
cd x-claude-block
python3 -I plugins/claudelock/entry.py start
```

Windows PowerShell：

```powershell
git clone https://github.com/fengziadmin/x-claude-block.git
cd x-claude-block
python.exe -I "plugins\claudelock\entry.py" start
```

如果 `python.exe` 不在 PATH，用完整解释器路径（和安装 Claude Code 插件时 `--config python=...` 用的是同一个）。

它同样会创建 `~/.claudelock/`，等第一次出口校验结束后返回。保持 guard 运行；关闭终端不会停。

### 2. 设置系统代理

**macOS**（推荐，使用仓库里的脚本；在仓库目录执行）：

```sh
./scripts/system-proxy.sh on --apply
```

脚本会对所有网络服务设置 HTTP/HTTPS 代理 `127.0.0.1:8787`，需要输入管理员密码。查看当前设置：

```sh
./scripts/system-proxy.sh status
```

也可以手动设置：系统设置 → 网络 → Wi-Fi / 以太网 → 详细信息 → 代理 → 打开「网页代理 (HTTP)」和「安全网页代理 (HTTPS)」，地址都填 `127.0.0.1`，端口 `8787`；「绕过代理」填 `localhost, 127.0.0.1`。

**Windows 10 / 11**：

设置 → 网络和 Internet → 代理 → 手动设置代理 → 编辑：

- 地址：`127.0.0.1`
- 端口：`8787`
- 打开「使用代理服务器」
- 保存

不要用 `netsh winhttp`：它只设置 WinHTTP，Claude Desktop 这类 Chromium/Electron 应用读取的是 Windows 用户代理设置。

### 3. 重启并验证 Claude Desktop

完全退出 Claude Desktop（macOS `Cmd+Q`；Windows 从托盘退出），再重新打开。之后它的请求会经过 guard。

- 打开看板 <http://127.0.0.1:8788/>：出口符合时「放行请求」会增加；出口不符时 Claude Desktop 会提示网络错误，看板的「阻断请求」和事件里会出现 `403` 及原因。如果 Desktop 已经发出请求但计数一直是 0，说明它没有走系统代理。
- 若修改了授权网络，Desktop 侧不需要重装，guard 校验通过后会恢复。

如果 Claude Desktop 没有跟随系统代理（少数版本/环境），可以尝试用 Chromium 的代理参数启动作为兜底：

```sh
# macOS（先退出 Claude Desktop）
open -a "Claude" --args --proxy-server=http://127.0.0.1:8787
```

```powershell
# Windows（先退出 Claude Desktop；路径从开始菜单快捷方式里查）
& "C:\...\Claude.exe" --proxy-server=http://127.0.0.1:8787
```

这是兜底手段，不同版本可能忽略该参数；优先使用系统代理。

### 4. 注意事项

- **系统代理是全局的**：所有遵循系统代理的应用都会走 ClaudeLock，不只是 Claude。出口不符时这些应用也会断网，这是预期行为。
- Desktop 可能开机自启，早于 guard；如果启动后连不上，先启动 guard，再重启 Claude Desktop。
- 不需要 Desktop 时，先退出 Claude Desktop，再关闭系统代理（macOS `./scripts/system-proxy.sh off --apply`，Windows 关闭「使用代理服务器」），最后停 guard。

## 运行中怎么判断是否正常

Claude Code 用户把第一条命令末尾的 `start` 换成 `status`（不需要令牌）：

```sh
python3 -I "/Users/你/.claude/plugins/cache/.../entry.py" status
```

Desktop 独立运行的用户（在仓库目录）：

```sh
python3 -I plugins/claudelock/entry.py status
```

另外两种方式：

- 看板：<http://127.0.0.1:8788/>（只读不需要令牌）
- 诊断：把 `status` 换成 `doctor`，会重新探测出口、本机网络和策略。

状态含义：

| 状态 | 含义 | `launch` / Desktop |
|---|---|---|
| `OK` | 出口符合锁定策略 | 允许 |
| `BLOCK` | 出口不符，或探测失败（fail-closed） | 拒绝 |
| `VERIFY` | 首次校验尚未完成 | 拒绝 |
| `PAUSED` / `DISARMED` | 已暂停 / 未上锁（仍全部阻断） | 拒绝 |
| `STALE` | 判定过期，正在重新校验 | 拒绝 |

![ClaudeLock 看板](docs/dashboard.png)

默认每 5 秒重新探测一次，判定 12 秒过期；每个新外发连接都会检查，判定失败时已建立的外发连接会被主动断开。看板上「重新校验」不需要令牌；「上锁 / 暂停 / 恢复 / 改配置」需要 `~/.claudelock/control.token` 里的控制令牌，防止本机进程随手解锁。

## 停止与重启

**Claude Code**：先退出受保护的会话，再把第一条命令末尾的 `start` 换成 `stop`：

```sh
python3 -I "/Users/你/.claude/plugins/cache/.../entry.py" stop
```

**Claude Desktop**：先退出 Claude Desktop，关闭系统代理，再停 guard：

```sh
# 在仓库目录执行
# macOS
./scripts/system-proxy.sh off --apply
# Desktop 独立运行时
python3 -I plugins/claudelock/entry.py stop
```

`stop` 会让 guard 正常关闭并等待端口释放。之后要用，重新运行 `start` 即可，不需要重装。

## 常见卡点

- **`launch` 提示「ClaudeLock 拒绝启动 Claude」**：原因在冒号后面。先 `status` 或看看板；最常见是出口不符，或第一次探测还没完成。
- **Claude Desktop 仍然直连**：确认系统代理已开启并重启过 Desktop；用 `--proxy-server` 兜底；如果 Desktop 已经发请求但看板计数一直是 0，说明它没经过 guard。
- **`start` 提示「已在运行」**：guard 是全局的，直接 `launch` 或设置系统代理；不要启动第二份。
- **端口被占用**：改 `~/.claudelock/config.json` 里的 `proxy.port` / `control.port`，`stop` 后重新 `start`；已有会话需要重新 `launch`，Desktop 需要把系统代理改成新端口。
- **`stop` 提示缺少控制令牌**：`stop` 要和 `start` 使用同一个用户、同一份配置（默认都是 `~/.claudelock`）；令牌文件是 `control.token`。
- **`launch` 找不到 `claude` / `claude.exe`**：确保原生 Claude Code 在 PATH；Windows 需要 `claude.exe`，不是 npm 生成的 shim。
- **插件升级后命令失效**：缓存路径带版本号。重新运行 `/claudelock:setup` 拿新路径；旧版本目录可能已被清理。
- **`/claudelock:setup` 所在会话本身不受保护**：它运行在 guard 启动之前，不要在这个会话里处理敏感内容。

## 修改锁定策略

首次 `start` 会在用户目录生成配置：

- macOS：`~/.claudelock/config.json`
- Windows：`%USERPROFILE%\.claudelock\config.json`

默认只允许 `CA`。改 `expected.countries` 后需要 `stop` / `start` 让 guard 重新加载；Claude Desktop 和 Claude Code 共用同一份配置。完整字段和示例见 [`config/config.example.json`](config/config.example.json)，运行 `doctor` 可以看到当前实际出口、ASN、DNS 和每一项判定的原因。
