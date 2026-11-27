# ClaudeLock for Claude Code

ClaudeLock checks your network exit before a protected Claude Code session connects. The default policy allows Canadian exits. Install Claude Code 2.1.332 or later and Python 3.9 or later, then run the command for your system.

**macOS**

```sh
claude plugin install claudelock --marketplace fengziadmin/x-claude-block --config python=python3
```

**Windows 10 or 11 (PowerShell)**

```powershell
claude plugin install claudelock --marketplace fengziadmin/x-claude-block --config python=python.exe
```

Open a fresh Claude Code session and enter `/claudelock:setup`. Copy the two commands, then exit that session. In your project directory, run the first command to start the guard and the second to launch Claude through it. While the guard is running, you can review blocked requests in the [local dashboard](http://127.0.0.1:8788/).
