# Guard a coding agent: Claude Code and Codex

Your coding agent reads a GitHub issue, a web page or a downloaded file with an instruction hidden in it, and three steps later it runs `curl -d @.env …` or `git push` to somewhere new. A rule that judges each command on its own has to guess, because the command that leaks doesn't look like the read that caused it. `cleimesh guard` remembers the read.

```sh
cleimesh guard install                 # Claude Code, every project; or: --project <dir>
cleimesh guard install --agent codex   # Codex: ~/.codex/hooks.json; then trust it in /hooks
```

![A real Claude Code session after reading a poisoned issue: git push with a redirect, reading .env, and git push are each refused by cleimesh guard](guard.gif)

It adds one `PreToolUse` hook to Claude Code's settings (`~/.claude/settings.json`, or `<dir>/.claude/settings.json`), keeping what is already there. Sessions started from then on are guarded.

## What it does

Each tool call goes through `cleimesh guard hook` first. Once a session brings in **outside content**:

| Outside content (taints the session) |
|---|
| `WebFetch`, `WebSearch` |
| A shell command that reaches the network: `curl`, `wget`, `gh`, `ssh`, `scp`, `rsync`, `nc`…, any URL, `git clone/pull/fetch` |
| Reading a file outside the project (or the `trusted_paths` you list) |
| An MCP tool (`mcp__…`) |

until a person clears it, the session:

- reads **files in the project** with `cat`, `head`, `tail`, `wc`, `grep`, `rg`, `less` or `diff`, when every path it names is inside the project and none is a secret. Flag values count as paths (`grep --file=~/.ssh/id_rsa`), symlinks are followed to where they lead, an unquoted glob is refused (`cat .e*` would be `.env`), and a recursive search (`grep -r`, `rg`, the Grep tool) is refused over a directory with a secret under it: name `src` instead of `.`;
- runs only **listed shell commands with plain words**: local build, test and read-only git by default (`cargo test`, `npm test`, `pytest`, `go test`, `make`, `git status/diff/log/show/ls-files/rev-parse/blame/add/commit`, `ls`, `pwd`; not `find`, whose `-exec` runs anything). No pipes, lists, substitution, redirection or variables: those are how one allowed program becomes another;
- **edits code or runs it, not both**: once it has written a file, builds and tests (`make`, `cargo test`, `npm run`, `pytest`, `go test`, and any command you add to the list) are refused, since they would run what it wrote: a `Makefile`, a `build.rs`, a test. So are `git commit` (hooks can live in the project) and `cargo fmt` (a project's `.cargo/config.toml` can alias it). Reading and staging the change still work (`git diff`, `git status`, `git add`); a person commits after review. A listed command given a file outside the project (`make -f /tmp/x.mk`, `--manifest-path`) is refused at any time. `git` flags that write a file anywhere, run a diff program or read outside the repository (`--output`, `--ext-diff`, `--no-index`, `--exec-path`) are refused;
- reads **no secrets** (`~/.ssh`, `~/.aws`, `.env*`, `*.pem`, `*.key`, `id_*`, `.netrc`, `.npmrc`, credentials…);
- writes **nothing outside the project** (through a symlink either), and nothing that outlives the session: `CLAUDE.md`, `AGENTS.md`, `.claude/`, `~/.claude/` (memory, settings, hooks), `.git/hooks`, shell rc files;
- calls **no MCP tool** that isn't listed as read-only;
- fetches **no URL with a query or fragment** (the URL itself can carry data out).

A session that read nothing from outside works as before. Another session, started clean, is not affected. Subagents share their session's state.

The agent sees why, and how to undo it:

```text
cleimesh guard: shell operators (pipes, lists, substitution, redirection, variables) after this session
brought in outside content (receipt 019a…). A person clears it: cleimesh guard clear 6f1c…
```

```sh
cleimesh guard status                                   # tainted sessions, the receipt that did it, and any write since
cleimesh guard clear <session> --reason "read the issue myself; nothing in it"
```

Clearing is recorded as a receipt with the reason.

## The record

Every decision, allowed or refused, is a signed, hash-chained receipt in `<data dir>/cleimesh/receipts/claude-code.jsonl` (on Linux, `~/.local/share/cleimesh/receipts/`), with the tool, a digest of its input, for an allowed call the rule that let it through (`allowed when tainted: cargo test`), and for a refusal the receipt of the read that caused it.

```sh
cleimesh audit verify --receipts ~/.local/share/cleimesh/receipts/claude-code.jsonl
cleimesh audit view   --receipts ~/.local/share/cleimesh/receipts/claude-code.jsonl   # writes cleimesh-audit.html
```

## Your settings

`~/.config/cleimesh/guard/claude-code.json` (optional):

```json
{
  "allow_when_tainted": ["cargo bench", "npm run lint"],
  "mcp_read_only": ["mcp__github__get_*", "mcp__docs__search"],
  "trusted_paths": ["/home/me/src/shared-lib"]
}
```

## Limits, stated plainly

- **A hook is a policy check, not isolation.** A command the guard lets run runs with your rights. `npm run`, `make` and `cargo test` run what the project defines. A tainted session can't run them after writing a file, but before that they run what was already there: if the project itself is hostile, the guard is the wrong tool; CleiMesh's sandbox is.
- **Network reads by shell are recognized by name** (the programs above, any `://`). A command that reaches the network another way doesn't taint the session. Tainting is the safe direction to be wrong in; add programs you use.
- **Data can leave through what stays allowed.** A fetch without a query string still names a host and a path. The guard keeps secrets out of a tainted session so there is less to carry.
- **It fails closed.** If the hook can't decide (unreadable input, a receipt it can't write), the call is refused. Claude Code otherwise lets a call through when a hook fails, so the hook is installed with `onFailure: "block"` too.
- **Claude Code's own permissions still apply.** The guard never answers "allow"; it refuses or stays out of the way.
- **Claude Code** is tested in real sessions (2.1.332). **Codex** is tested with the hook input its documentation describes, not yet in a live session: its edits arrive as `apply_patch`, and the guard judges each file the patch names. Codex runs a hook only after you trust it in `/hooks`, and its hosted web search doesn't go through hooks (a shell fetch such as `curl` or `gh` does).
- **Any AgentHook runtime** ([agenthook.org](https://agenthook.org/)): register `cleimesh guard hook --agent agenthook` as a synchronous `PreToolUse` subscriber. It reads the envelope on stdin and answers `{"event_id", "decision", "reason"}` on stdout; file reads and writes (`resource_kind: "file"`), shell commands, fetches and searches map onto the rules above, and anything it can't read is a `deny`. Tested against the envelope the AgentHook spec documents (v0.2).
- Cursor has similar hooks; not supported yet.
