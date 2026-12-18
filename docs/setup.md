# Purify setup

[한국어 설치·설정 가이드](setup.ko.md) · [Back to README](../README.md)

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
