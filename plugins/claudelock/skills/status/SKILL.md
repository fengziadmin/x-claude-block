---
name: status
description: 查看 ClaudeLock 守护进程的状态和最近的出口校验结果
disable-model-invocation: true
---

使用当前系统的终端执行以下命令，并用用户的语言报告守护进程状态和校验原因。如果输出来自落盘快照，请明确说明它是历史记录。保留本地 IP、SSID 和出口 IP 的隐私，除非用户要求显示。

```sh
python3 -I "${CLAUDE_PLUGIN_ROOT}/entry.py" status
```

在原生 Windows 上使用 PowerShell 和 `python.exe` 替代 `python3`。如果用户选了自定义 Python 路径，使用其配置的解释器；PowerShell 用 `& "解释器完整路径"` 调用。

如果守护进程异常导致 PowerShell 工具也被钩子拒绝，用 Read 读取用户状态目录下的 status.json（默认在用户目录的 .claudelock 中）。报告快照的生成时间并注明当前运行状态尚未确认；文件也不存在时，说明暂无可读状态。
