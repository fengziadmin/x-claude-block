# ClaudeLock

> 把你的 Claude 锁起来：当你出现网络波动时，让 Claude 的请求被阻断。

ClaudeLock 在本机运行一个出口校验代理。Claude 的请求只有从符合策略的网络出口发出时才放行；出口不符或无法确认时直接阻断（fail-closed）。默认只允许加拿大（`CA`）。

- **Claude Code**：安装插件，用 `start` / `launch`。
- **Claude Desktop**：不装插件，启动同一个 guard，再设置系统代理。

## Claude Code

### 安装

需要 Claude Code 2.1.332+ 和 Python 3.9+。任选一条：

```sh
# macOS
claude plugin install claudelock --marketplace fengziadmin/x-claude-block --config python=python3
```

```powershell
# Windows PowerShell（需要原生 claude.exe）
claude plugin install claudelock --marketplace fengziadmin/x-claude-block --config python=python.exe
```

### 运行

1. 新开一个 Claude Code 会话，输入 `/claudelock:setup`，复制它给出的两条命令。
2. 在普通终端运行第一条 `start`，等它显示「当前网络已通过锁定校验」。
3. 在项目目录运行第二条 `launch`。之后每次新会话只重复这一步。

停止：退出 Claude，把第一条命令里的 `start` 换成 `stop`。看板：<http://127.0.0.1:8788/>。

说明：

- `start` 是全局的，只跑一次；关掉终端 guard 也不会停。
- `launch` 只在出口校验通过时启动 Claude，否则拒绝并返回 `2`。
- 命令里是 setup 输出的真实路径，不要原样粘贴 `${CLAUDE_PLUGIN_ROOT}`。

## Claude Desktop

Claude Desktop 不能使用 `launch`，也不需要插件；它走系统代理（同样需要 Python 3.9+）。

1. 启动 guard：
   - 装过 Claude Code 插件：运行 `/claudelock:setup` 的第一条 `start`。
   - 只用 Desktop：克隆仓库后启动（不需要安装）：
     ```sh
     git clone https://github.com/fengziadmin/x-claude-block.git
     cd x-claude-block
     python3 -I plugins/claudelock/entry.py start
     ```
     Windows 用 `python.exe -I "plugins\claudelock\entry.py" start`。
2. 把系统 HTTP/HTTPS 代理设为 `127.0.0.1:8787`：
   - macOS：在仓库目录运行 `./scripts/system-proxy.sh on --apply`；或在「系统设置 → 网络 → Wi-Fi/以太网 → 详细信息 → 代理」里手动填写。
   - Windows：设置 → 网络和 Internet → 代理 → 手动设置代理，地址 `127.0.0.1`，端口 `8787`。
3. 完全退出并重新打开 Claude Desktop，看看板的「放行请求」是否增加。

停止：先退出 Claude Desktop，再关闭系统代理（macOS 用 `./scripts/system-proxy.sh off --apply`，Windows 在设置里关闭；手动设置的也手动关掉），最后把启动命令里的 `start` 换成 `stop`。

> 系统代理是全局的：所有遵循系统代理的应用都会走 ClaudeLock。如果 Desktop 仍直连，可尝试用 `--proxy-server=http://127.0.0.1:8787` 启动它。

## 状态与配置

- 把启动命令里的 `start` 换成 `status` 查看状态；`doctor` 可诊断出口、DNS 和策略。
- `OK` 放行；`BLOCK` 出口不符；`VERIFY` 首次校验中；`PAUSED` / `DISARMED` 仍然全部阻断。
- 配置文件：macOS `~/.claudelock/config.json`，Windows `%USERPROFILE%\.claudelock\config.json`。默认只允许 `CA`，修改后 `stop` / `start` 生效。
- 看板上的上锁、暂停、恢复需要 `~/.claudelock/control.token` 里的令牌；查看状态不需要。
- 完整配置字段见 [`config/config.example.json`](config/config.example.json)。

## 常见问题

- **`launch` 被拒绝**：看提示里的原因，通常是出口不符或第一次校验还没完成。
- **Claude Desktop 仍直连**：确认系统代理已开启并重启过 Desktop；看板计数一直是 0 就说明没走代理。
- **端口被占用**：改 `~/.claudelock/config.json` 里的 `proxy.port` / `control.port`，重启 guard；Desktop 的系统代理端口也要同步改。
- **插件升级后命令失效**：重新运行 `/claudelock:setup`，用新的路径替换旧命令。
