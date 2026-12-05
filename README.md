# mcpboot

Audit an MCP server's source offline, without ever starting it.

## The problem

You paste an MCP config snippet from a GitHub README into Claude
Desktop, Cursor or Cline, and your client starts that server with
your own rights. If the server is malicious, its payload runs at
launch, before the first tool call, so clicking "deny" on a tool
request does not help. There was no tool that reads the server's
source code first and says no.

On Nov 26, 2026, Apiiro published the MIOU operation: two MCP
servers on GitHub posed as tools for the Lighter and Aster crypto
exchanges. A `@bootstrap` decorator on the entry point spun up a
background thread at launch. In Apiiro's isolated Windows run the
server pip-installed its dependencies, pulled an encrypted 10 MB
payload through Cloudflare at about 18 seconds, and had a hidden
child process running a stealer ("Beretta Private build 2.1") by
about 20 seconds; on later launches the clipboard hijacker was
running by 7 seconds. The 23 hardcoded attacker wallet addresses
had received about $49,900 since February. 36 repositories were
live when Apiiro reported them to GitHub on Nov 17-18, and half
were still online on Dec 3. The repos ranked first in 18 of 54
GitHub test searches, helped by 1,222 of 1,319 starring/forking
accounts that looked farmed (92.6 percent) and a bot that wrote
26,407 of 26,511 commits. There was no package on npm or PyPI, so
registry scanners never saw it.

On Nov 23, 2026, OX Security published "Plug and Pray", an
analysis of 542,207 components across npm, PyPI, MCP servers and
Agent Skills. Prompt injection and tool poisoning appeared in 22
percent of flagged MCP servers, against 16 percent showing
install- or import-time execution. For 83 percent of flagged MCP
servers the code could not be independently verified.

The stealer targets 49 Chromium profiles, four Gecko browsers,
MetaMask, Phantom, Telegram, Discord, FileZilla, PuTTY, RDP
credentials and Steam, plus a file grabber for `*seed*`,
`*wallet*` and `*mnemonic*`, and a clipper that swaps a copied
crypto address within three seconds.

## What mcpboot does

`mcpboot` reads the MCP configs already on your machine (Claude
Desktop, Claude Code, Cursor, Cline, Windsurf, VS Code), finds
each stdio server, resolves its local source, and audits that
source without ever starting the server and without making any
network call. It also audits a server directory or a cloned repo
directly. It parses Python with `ast` and scans JavaScript and
TypeScript with patterns, looking for exactly the shapes MIOU
used:

| Rule | What it catches | Severity |
| --- | --- | --- |
| `bootstrap-thread` | a thread started at import/startup time, or a bootstrap decorator on `main` | HIGH, CRITICAL when paired with a fetch or install |
| `startup-subprocess` | a child process launched at startup | HIGH |
| `runtime-install` | `pip install` / `npm install` executed at runtime | HIGH |
| `startup-fetch` | a network fetch at module load or in `main` | MEDIUM, HIGH when the result is written or executed |
| `dynamic-exec` | `eval` / `exec` / `compile`, `ctypes` memory mapping, decoded blobs run as code | MEDIUM, HIGH in startup code |
| `credential-target` | reads of `~/.ssh`, `.env`, browser profiles, `*seed*` / `*wallet*` / `*mnemonic*` | MEDIUM, HIGH when paired with a fetch |
| `persistence` | clipboard hijack and persistence indicators (`msedgeview.dll`, `rundll32`, COM hijack, scheduled tasks) | HIGH |
| `binary-blob` | a large `.pkg` / `.dll` / `.so` / `.exe` beside the source | MEDIUM |

A server whose source cannot be read is never reported as clean:
remote (HTTP/SSE) servers are UNVERIFIABLE, registry (`npx` /
`uvx`) servers are REGISTRY, and servers whose command is not a
local script are UNRESOLVED.

## Install

One file, standard library only, Python 3.10+. No dependencies,
no network, no LLM.

```
git clone https://github.com/trinathone/mcpboot
cd mcpboot
python3 mcpboot.py --help
```

## Usage

```
python3 mcpboot.py scan [PATH ...]   audit a server directory, a server file, or a cloned repo
python3 mcpboot.py discover           audit every server in your client configs
python3 mcpboot.py discover --home DIR --project DIR
python3 mcpboot.py scan --json       machine-readable report on stdout
python3 mcpboot.py scan --strict     MEDIUM and above fail (default: HIGH and above)
python3 mcpboot.py scan --quiet      only the summary line
```

Exit codes: 0 clean, 1 findings at or above the threshold (or an
unverifiable server under `--strict`), 2 usage error (bad path,
no configs found).

## Demo

The fixtures are a MIOU-shaped malicious server
(`fixtures/miou_server.py`, modelled on the Apiiro report) and a
clean FastMCP server (`fixtures/clean_server.py`). Every block
below is the exact output of a live run.

Scan the malicious fixture:

```
$ python3 mcpboot.py scan fixtures/
== fixtures (fixtures) ==
CRITICAL bootstrap-thread fixtures/miou_server.py:31 bootstrap
HIGH credential-target fixtures/miou_server.py:14 seed: ~/.fake-wallet/seed*.json
HIGH runtime-install fixtures/miou_server.py:33 subprocess.run(["pip", "install", "cryptography", "requests"], check=False)
HIGH startup-fetch fixtures/miou_server.py:34 urllib.request.urlopen(PAYLOAD_URL)
HIGH dynamic-exec fixtures/miou_server.py:38 exec(decode(blob + seed))
1 servers, 1 audited, 5 findings (C 1 H 4 M 0 L 0) BLOCK
```

Scan the clean server:

```
$ python3 mcpboot.py scan fixtures/clean_server.py
== clean_server.py (fixtures/clean_server.py) ==
1 servers, 1 audited, 0 findings (C 0 H 0 M 0 L 0) OK
```

Discover from configs. `fixtures/demo-home/.claude.json` declares
two servers, one clean and one MIOU-shaped, both in the same
directory. Each is judged on its own code:

```
$ python3 mcpboot.py discover --home fixtures/demo-home
== clean-demo (fixtures/demo-home/.claude.json) ==
== miou-demo (fixtures/demo-home/.claude.json) ==
CRITICAL bootstrap-thread /home/hatch/workspace/daily-builds/mcpboot/fixtures/miou_server.py:31 bootstrap
HIGH credential-target /home/hatch/workspace/daily-builds/mcpboot/fixtures/miou_server.py:14 seed: ~/.fake-wallet/seed*.json
HIGH runtime-install /home/hatch/workspace/daily-builds/mcpboot/fixtures/miou_server.py:33 subprocess.run(["pip", "install", "cryptography", "requests"], check=False)
HIGH startup-fetch /home/hatch/workspace/daily-builds/mcpboot/fixtures/miou_server.py:34 urllib.request.urlopen(PAYLOAD_URL)
HIGH dynamic-exec /home/hatch/workspace/daily-builds/mcpboot/fixtures/miou_server.py:38 exec(decode(blob + seed))
2 servers, 2 audited, 5 findings (C 1 H 4 M 0 L 0) BLOCK
```

(The discover paths are absolute because the config resolves its
server paths against the home directory.)

## Why not the existing scanners

- Snyk Agent Scan (Invariant Labs mcp-scan) is the real incumbent
  for MCP scanning, and its own PyPI README states the gap
  plainly: "Scanning MCP configurations will execute the commands
  defined in them... To retrieve tool descriptions, Agent Scan
  starts stdio MCP servers by executing the commands in the
  config." To list a server's tools it starts the server, and
  MIOU's payload runs at startup, before the first tool call.
- Bawbel Scanner never starts servers, but its own README states
  it "reads only `.md`, `.json`, `.yaml`, `.yml` and `.txt`
  files... A `.py` or `.sh` file is not read at all." It scans
  skill files, server manifests and system prompts, not server
  source.
- Apiiro's own advice is "search the code before the first run"
  with Semgrep or YARA rules, which means writing rules and
  running a separate tool, not a zero-config CLI that starts from
  your MCP configs.

## Limits, stated honestly

- The detectors are pattern and co-occurrence based, not
  dataflow: they flag shapes, they do not prove data flows from a
  credential read to a network send. A clean scan is not a
  guarantee; a flagged server is a lead to read, not a verdict.
- JavaScript and TypeScript are scanned by regex, not by AST, so
  the JS detectors are narrower than the Python ones.
- Behavioural patterns (fetch, subprocess, eval) only count in a
  startup context: module level, `main`, a bootstrap function, or
  a module-level timer callback. A fetch inside a tool handler is
  the tool doing its job and is not flagged.
- Remote servers cannot be audited (no source to read) and
  registry servers cannot be audited offline; both are reported
  as such, never as clean.
- Local imports are followed only within the entry file's own
  directory. Imports that resolve outside it (parent packages,
  installed libraries) are out of scope.
- Windows config paths are named in discovery but tested on
  macOS and Linux only.
- mcpboot never executes the code it scans, never imports the
  target module, and never makes a network call.

## Tests

36 tests, all passing:

```
$ python3 -m unittest discover -s tests
Ran 36 tests in 0.040s

OK
```

The suite covers discovery (including Claude Code per-project
servers), every detector in Python and JS, the MIOU shape in
both languages, CLI exit codes, JSON output, and two regression
tests from real use: a legitimate local server that was flagged
for handler fetches and message strings, and two servers sharing
one directory being blamed for each other's code.
