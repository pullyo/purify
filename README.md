# Purify

**A read-only security scanner for AI agent configurations and development projects.**

![Purify illustration: an illustrated figure in protective gear holding a green toy water pistol](docs/purify.png)

Purify looks for suspicious traces in files and settings without running the code it reads. It reports findings and inspection gaps; it does not disinfect, delete, or quarantine files.

## Quick start

Use Python 3.11 or later on macOS. The scanner uses the Python standard library.

```sh
git clone https://github.com/pullyo/purify.git
cd purify
./purify
```

At the path prompt, drag one file or folder from Finder into Terminal and press Enter. On the first scan, Purify asks before creating its private local settings directory. Press Enter on an empty line to quit without scanning.

For scripts or a saved report, after first-run setup:

```sh
./purify scan "/path/to/project"
./purify scan --json "/path/to/project"
./purify audit --help
```

The default policy runs offline with no model calls. The broader audit uses configured roots; begin with an explicit file or folder if you want a narrowly scoped scan.

## What the result means

| Result | Meaning |
| --- | --- |
| `CLEAN` | No configured rule raised an alert in the inspected content. This is not proof that a file or machine is safe. |
| `GRAY` | At least one finding still needs review. |
| `HARD_BLOCK` | A high-priority rule matched. Inspect the reported evidence; this is not proof of infection. |
| `ERROR` or `complete=false` | Something prevented complete inspection. Review the reported errors or coverage gaps. |

Purify checks for indicators such as hidden characters, suspicious agent instructions and startup hooks, and risky tool permissions. It is not a full antivirus, a process monitor, or an automatic remediation tool.

## Tests

```sh
python3 -B -m unittest discover -s tests -q
```

The test suite uses fixtures. The Qwen versus Nemotron evaluation has not been completed; neither model is bundled.
