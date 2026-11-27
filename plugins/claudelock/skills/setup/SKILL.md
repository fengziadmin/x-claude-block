---
name: setup
description: 查看本机 ClaudeLock 守护进程和受保护会话的启动步骤
disable-model-invocation: true
---

向用户展示下面两条终端命令，保留展开后的插件路径。第一条启动本机守护进程并等待首次出口探测结果（打印通过或不通过），第二条在出口校验通过后启动新的 Claude Code 会话；如果第一条显示不满足策略，第二条会被拒绝。说明默认允许的国家是 CA，用户可在 ~/.claudelock/config.json 调整策略并重启 guard。当前会话的代理环境在启动时确定。

```sh
python3 -I "${CLAUDE_PLUGIN_ROOT}/entry.py" start
python3 -I "${CLAUDE_PLUGIN_ROOT}/entry.py" launch
```

在原生 Windows 上使用 PowerShell 和 `python.exe` 替代 `python3`。如果用户选了自定义 Python 路径，使用其配置的解释器；PowerShell 用 `& "解释器完整路径"` 调用。
