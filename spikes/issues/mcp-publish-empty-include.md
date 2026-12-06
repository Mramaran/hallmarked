# mcp_publish with an empty include_tools publishes every runtime tool (exec.run, file.write, git.commit)

**Environment:** openminion 0.1.25 (PyPI), Python 3.12, Linux.

> Possibly security-relevant: consider whether this belongs under SECURITY.md instead of a public issue.

## Summary

`MCPPublishConfig` defaults to `enabled: false` with `include_tools: []`. Setting only
`runtime.mcp_publish.enabled: true` makes `openminion mcp serve` publish all 181 runtime tools,
including `openminion.tool.exec.run`, `file.write`, `file.trash`, `git.commit` and `git.checkout`
(`tools/mcp/server/published.py:342-372`: an empty include list allows everything). A user who
enables publishing to expose one tool exposes shell execution and file writes to any MCP client
that can start the server.

## Reproduce

Set `"runtime": {"mcp_publish": {"enabled": true}}` in `agents.json`, then send `initialize` and
`tools/list` to `openminion mcp serve` over stdio. Observed: 181 tools, including the ones above.
With `"include_tools": ["time.*"]` only the 9 `time.*` tools are published (control).

## Fix idea

Treat an empty `include_tools` as "publish nothing" (or require it when `enabled` is true), and
never publish tools whose posture is `dangerous` or above `READ_ONLY` unless listed explicitly.
`openminion doctor` could warn when publishing is enabled without an include list.
