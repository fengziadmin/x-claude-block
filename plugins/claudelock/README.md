# ClaudeLock for Claude Code

> For the one-command installer that configures Claude Code, Claude Desktop, and login startup together, see the repository README. This page documents the Claude Code plugin flow.

ClaudeLock checks your network exit before a protected Claude Code session connects. The default policy allows Canadian exits. Install Claude Code 2.1.332 or later and Python 3.9 or later, then run the command for your system.

**macOS**

```sh
claude plugin install claudelock --marketplace fengziadmin/x-claude-block --config python=python3
```

**Windows 10 or 11 (PowerShell)**

```powershell
claude plugin install claudelock --marketplace fengziadmin/x-claude-block --config python=python.exe
```

## Running

Open a fresh Claude Code session and enter `/claudelock:setup`. It prints two commands containing the absolute path of the installed plugin (the path includes the plugin version). Copy them, then exit that session.

1. Run the `start` command in a normal terminal, from any directory. It creates `~/.claudelock/`, launches the background guard, waits for the first egress check, and prints `PASS` or the blocking reason. The guard keeps running after the terminal closes, and one guard serves the whole user account.
2. Open your project directory and run the `launch` command. It asks the guard for `/health`; if the check is not `OK` it refuses to start Claude, otherwise it sets `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` to the local proxy and starts native `claude` in the current directory.
3. For later sessions, repeat only `launch`. To stop, exit Claude first, then run the same command with `stop` instead of `start`.

While the guard is running, the [local dashboard](http://127.0.0.1:8788/) shows the current exit and blocked requests. Run `status` (replace `start` with `status`) for the same information in the terminal. The guard re-checks the exit every 5 seconds by default; new connections are checked per request, and an already-open connection is closed when the check fails.

If `launch` refuses with a reason, fix that first: the most common causes are a non-matching exit country or a first check that has not completed yet. The policy lives in `~/.claudelock/config.json`; after editing it, `stop` and `start` the guard.

Claude Desktop does not run Claude Code plugins. Use the same guard with the macOS/Windows system proxy; setup steps are in the repository README.
