<div align="center">

# Purify

**A zero-dependency, read-only security scanner for AI agent configurations and development projects.**

![Purify banner: an illustrated figure in protective gear holding a green toy water pistol](docs/purify.png)

</div>

Purify inspects the places AI coding agents read before they touch a project — `.claude` settings, rules, and hooks, `.cursor` rules and hooks, `.vscode` tasks, MCP server configs (`.mcp.json`, `.cursor/mcp.json`, `mcp.json`), and `SKILL.md` skills — alongside the source tree itself. It looks for hidden Unicode (zero-width, bidi, and tag characters), encoded payloads, prompt-injection instructions, startup hooks, auto-approved tools, and other risky configuration or code patterns, then reports both its findings and any gaps in coverage.

Purify runs on Python 3.11+ with only the standard library — nothing to install, no virtualenv, no Node. Scans never execute the code they read: a `sys.addaudithook` runtime guard refuses subprocess creation, dynamic library loading, and IP sockets, and nothing is written to the scanned tree. The default policy is offline with no model calls; online CVE and license lookups are opt-in and limited to package registries.

## What Purify Covers

| Area | What it does |
| --- | --- |
| Strict read-only runtime | Enforces `sys.addaudithook` guards that block process creation, `ctypes.dlopen`, and network sockets; the scanned tree is never modified. |
| Zero dependencies | Python 3.11+ standard library only. Clone and run — no `pip install`, no lockfile, no build step. |
| Agent-surface inspection | Reads `.claude/`, `.cursor/`, `.vscode/`, MCP server configs, `SKILL.md` skills, `CLAUDE.md`/`AGENTS.md`, and similar agent instruction files. |
| Cross-file correlation | Links related findings across files and config surfaces instead of judging each file in isolation. |
| Offline by default | Runs with no network access and no model calls under the default policy. |
| Optional CVE & license check | Queries OSV and package registries for known vulnerabilities and licenses across `npm`, `pip`, `go`, `cargo`, `composer`, and `gem` manifests and lockfiles. |

## Quick Start

Use Python 3.11 or later on macOS.

```sh
git clone https://github.com/pullyo/purify.git
cd purify
./purify
```

At the path prompt, drag one file or folder from Finder into Terminal and press Enter. On the first scan, Purify asks before creating its private local settings directory. Press Enter on an empty line to quit without scanning.

## Getting Started

```sh
./purify                                  # interactive banner and path prompt
./purify scan                             # scan the current directory
./purify scan /path/to/project            # scan a specific file or folder
./purify scan --json /path/to/project     # emit a machine-readable scan report
./purify audit --help                     # show options for a wider audit
./purify hook                             # PreToolUse guard: scan the file path from JSON on stdin
```

![Purify terminal demo showing interactive banner and HARD_BLOCK scan output](docs/purify-demo.png)

`./purify` with no arguments opens the interactive banner and prompts for a file or folder to scan. `scan` walks the given path without following symlinks and prints a verdict with its findings; `--json` emits the same result as a JSON document. `audit` is the wider pass over configured roots; add `--include-user-dirs` to include user folders with limited depth. For scripts or a saved report, use `scan --json` after first-run setup.

## Choose your setup

[한국어 설치·설정 가이드](docs/setup.ko.md)

| Mode | Setup |
| --- | --- |
| Manual file or folder scan | Run `./purify`. No agent, API key, or model is required. |
| Automatic check before an agent tool reads a file | Register `PreToolUse` once in the agent. The current instructions are for Claude Code, with no automatic installer. |
| Check startup instructions before prompt assembly | A separate integration in the host's startup loader is required. Installing Purify alone does not enable it. |
| AI advice for ambiguous results | Optional API and model configuration; run `--assist` only when you want advice. |

This checkout includes the scanner, PreToolUse hook, startup preflight command, and optional API advice. Cloning it does not install hooks or patch a host agent. The included Hermes launcher requires a separately integrated local Hermes loader; it does not install that integration.

## PreToolUse Hook (Auto-Guard)

`./purify hook` handles Claude Code's `PreToolUse` file-read payload. It reads the hook JSON payload from stdin (`tool_input.file_path` or `tool_input.path`), runs Purify's offline read-only static scan on that file (no network or model calls), and decides whether the read may proceed:

- `CLEAN` — exits `0` silently and the tool call continues.
- `GRAY`, `HARD_BLOCK`, or `ERROR` — prints a concise `[Purify Blocked]` message to stderr with the verdict, file path, and matched rule IDs and line numbers, then exits `2` to block the read.

By default it watches `.md`, `.mdc`, `.json`, `.yaml`, `.yml`, and `.toml` files; pass `--all` to scan any existing regular file. A missing `file_path`, a non-existent path, or a non-regular file exits `0` so unrelated tool calls pass through; malformed JSON on stdin prints an error to stderr and exits `2`.

Start with one project: merge the following entry into `.claude/settings.local.json`. Use `~/.claude/settings.json` only if you want it across all projects. Back up existing settings, preserve their other hooks and keys, and replace the absolute path in the example. See the [Claude Code hook reference](https://code.claude.com/docs/en/hooks).

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read",
        "hooks": [
          {
            "type": "command",
            "command": "\"/absolute/path/to/purify/purify\" hook"
          }
        ]
      }
    ]
  }
}
```

## Verdicts Reference

| Verdict | Meaning |
| --- | --- |
| `CLEAN` | No configured rule raised an alert in the inspected content. This is not proof that a file or machine is safe. |
| `GRAY` | At least one finding still needs review. |
| `HARD_BLOCK` | A high-priority rule matched. Inspect the reported evidence; this is not proof of infection. |
| `ERROR` or `complete=false` | Something prevented complete inspection. Review the reported errors or coverage gaps. |

Purify checks for indicators such as hidden characters, suspicious agent instructions and startup hooks, encoded payloads, and risky tool permissions. It is not a full antivirus, a process monitor, or an automatic remediation tool; it reports what it found and what it could not inspect, and it does not disinfect, delete, or quarantine files.

## Startup instruction gate

Use `./purify preflight /path/to/AGENTS.md` to check an existing startup instruction file offline before starting an agent.
For a trusted prompt loader, `./purify preflight --emit /path/to/AGENTS.md` emits only the exact bytes that passed the check.
Any non-clean result or read error returns a non-zero status and no file text. The loader must use those
bytes directly, not reread the path, and must stop on failure. This is separate from the PreToolUse hook.

The local Hermes integration is opt-in: on a Mac where the startup loader has been patched
to honor `PURIFY_STARTUP_GATE`, run `purify-hermes` from the project directory.
It checks `AGENTS.md` variants selected by the Hermes project-context loader. Other startup inputs
and agent runtimes are not covered by this integration. No provider or model is called by the check.

## Optional API advice for GRAY findings

No model is required for normal use. Use an existing **OpenAI-compatible Chat Completions** endpoint with `./purify scan --assist /path/to/project`, or use `./purify --assist` for the interactive picker. The compatible API is never called without this flag. `audit` remains offline.

Run your first interactive scan and approve creation of `~/.audit-harness`. Set its trusted policy to mode `0600`. Create a starting policy if none exists:

```sh
python3 -B -c 'import json, os; from aharness.trust import DEFAULT_POLICY, default_trust_root; p = default_trust_root() / "policy.json"; os.umask(0o077); p.open("x").write(json.dumps(DEFAULT_POLICY, indent=2) + "\n")'
```

Edit only the `judge` section in that file, preserving the other policy sections:

```json
{
  "enabled": false,
  "endpoint": null,
  "timeout_ms": 5000,
  "api": {
    "endpoint": "https://api.example.com/v1",
    "model": "provider/model-id",
    "max_requests_per_scan": 1,
    "max_output_tokens": 48,
    "token_limit_field": "max_tokens"
  }
}
```

- Keep `network.mode` set to `OFF` and the legacy judge disabled for `--assist`. Use a public HTTPS endpoint on port 443, or a local endpoint such as `http://127.0.0.1:8000/v1`. Base URLs and full `/chat/completions` URLs are accepted. Redirects and proxies are not followed.
- Provide an API key via the `PURIFY_JUDGE_API_KEY` environment variable from your usual secret manager; never put it in the policy, a command argument, or the repository. A key is required for remote APIs and optional for loopback. An OpenAI-compatible API is not the same as a ChatGPT subscription.
- The default is at most **one request per scan**, only for complete `GRAY` results, with at most two vetted matching excerpts and 48 output tokens (hard cap 64). There are no retries. Set `token_limit_field` to `max_completion_tokens` if your provider expects that name.
- A validated opinion is cached privately for seven days. The cache is bound to content hash, match, ruleset, model, endpoint, prompt and evidence. Set `max_requests_per_scan` to `0` for cache-only use. The cache stores only the short structured opinion, not the snippets or key.
- Remote use sends small, filtered excerpts to the selected provider. Redaction is not a guarantee against every secret pattern: use loopback or leave advice off for sensitive files. Invalid, timed-out, over-budget, or negative responses never clear findings or move a `GRAY` result to `CLEAN`. Advice is separate in both terminal and JSON output.

No separate local server is needed with a remote API. The previous Qwen Unix-socket launcher remains optional under `./purify --assist-local` (or `scan --assist-local`).

## Tests

```sh
python3 -B -m unittest discover -s tests -q
```

The test suite uses offline fixtures. No model or API key is bundled.
