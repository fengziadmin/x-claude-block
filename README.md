# ClaudeLock

ClaudeLock 是一个 Claude Code 插件。它检查你的公网出口，只有出口符合策略时，才允许通过本地代理连接。默认允许加拿大（`CA`）出口。

## 安装

先安装 Claude Code 2.1.332 或更新版本，以及 Python 3.9 或更新版本。在终端执行与你的系统对应的一条命令。

**macOS**

```sh
claude plugin install claudelock --marketplace fengziadmin/x-claude-block --config python=python3
```

**Windows 10 / 11**（PowerShell，需能运行 `python.exe` 和原生 `claude.exe`）

```powershell
claude plugin install claudelock --marketplace fengziadmin/x-claude-block --config python=python.exe
```

## 运行

1. 安装后打开一个新的 Claude Code 会话，输入 `/claudelock:setup`。它会给出带有本机插件路径的两条命令，复制后退出这个会话。
2. 在你要处理的项目目录打开终端，运行第一条命令（`start`）启动后台服务。
3. 运行第二条命令（`launch`）。出口检查通过后，会打开受保护的 Claude Code 会话。后台服务运行期间，之后开新会话只需重复这一步。

在浏览器打开 [本地看板](http://127.0.0.1:8788/) 即可查看当前出口和拦截记录。若你的预期出口不在加拿大，可在用户主目录的 `.claudelock/config.json` 中修改 `expected.countries`，然后重启后台服务。

要停止服务，先退出受保护的会话，再把第一条命令末尾的 `start` 换成 `stop` 执行。
