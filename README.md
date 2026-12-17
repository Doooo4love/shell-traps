# shell-traps

The deploy script had worked for months. Then someone renamed the
release directory, the `cd` at the top started failing, and the
script carried on anyway, in whatever directory it had been launched
from. The `rm -rf` a few lines later was relative. It deleted the
wrong tree, cheerfully, and exited 0, because the last command in
the script happened to succeed.

That class of bug is what this tool is for. Shell scripts rarely
stop where you think they stop. An unquoted variable splits into
three arguments. `rm -rf "$BUILD_DIR/"` deletes from the root when
BUILD_DIR was never set. `local version=$(cat VERSION)` reports
success even when the cat fails. `$?` read one `echo` too late is
always 0. None of these error when you write them. They just do
something else.

shell-traps scans shell scripts for those traps and explains, in
plain English, what will actually happen, with a stable rule id you
can grep for. Point it at files, a directory, or stdin. Standard-
library Python 3.9+, no dependencies, and it never executes the
scripts it scans.

It is a focused trap-finder, not a linter. If you want full static
analysis of shell scripts, use [ShellCheck](https://www.shellcheck.net/)
-- it is excellent, and this tool is not a replacement for it. What
shell-traps tries to do is explain a short list of silent-failure
traps in words, for people who don't yet know why the script did
that.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/shell-traps
shell-traps deploy.sh
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/shell-traps
cd shell-traps
python3 -m shell_traps deploy.sh
```

## What it looks like

There's a deliberately awful deploy script in `examples/`. Checking
it (output trimmed) gives:

```console
$ shell-traps examples/deploy.sh
examples/deploy.sh:1: info no-errexit: no set -e and no explicit error handling: if a command in the middle fails, the script carries on as if it worked, and the exit status is whatever the last command happened to return -- set -e (plus set -u and pipefail under bash) makes failures stop the script
examples/deploy.sh:5: warning cd-without-check: if this cd fails (typo, missing mount, renamed directory) the script keeps running in the current directory, and every relative path after it -- including any rm -- hits the wrong place; use 'cd ... || exit 1' or set -e
examples/deploy.sh:6: error rm-rf-variable: rm -rf on $BUILD_DIR: if BUILD_DIR is unset or empty this becomes 'rm -rf /' and deletes from there instead -- guard it with ${BUILD_DIR:?} or check it is non-empty first
examples/deploy.sh:7: warning for-over-ls: looping over $(ls ...) splits filenames on whitespace and mangles names with newlines or leading dashes, and ls output format varies -- use a glob instead: for f in ./*; do [ -e "$f" ] || continue; ...
examples/deploy.sh:8: warning unquoted-variable: unquoted $f is word-split and glob-expanded: a value with spaces becomes several arguments, a value like *.log expands to filenames, and an empty value vanishes entirely, shifting the remaining arguments -- write "$f" unless splitting is the point
examples/deploy.sh:10: error same-file-redirect: '> names.txt' truncates names.txt before the command reads it -- the shell sets up redirections first, so the input is already empty; write to a temp file and mv it over
...
examples/deploy.sh:17: warning dollar-question-clobbered: $? here is the exit status of the echo just before it, not of the command you meant to check -- echo almost always succeeds, so this reads 0; save the status first: cmd; rc=$?
...
shell-traps: 1 file(s), 2 error(s), 12 warning(s), 4 info
```

## Usage

```bash
shell-traps deploy.sh                  # one script
shell-traps deploy.sh backup.sh        # several
shell-traps scripts/                   # a directory: *.sh, recursively
shell-traps - < deploy.sh              # stdin
shell-traps --format json deploy.sh    # machine-readable findings
```

Findings print as `file:line: severity rule-id: explanation`,
followed by a one-line summary. Exit codes: 0 if everything is
clean (info findings don't count), 1 if any warning or error trap
was found, 2 for usage problems and unreadable files. That makes it
easy to drop into CI or a pre-commit hook for a scripts repo.

The shebang matters and is read: bashisms are only flagged in
scripts that claim to be `/bin/sh` (which is dash on Debian and
Ubuntu, and rejects `[[ ]]`, arrays, `source`, and friends), and
word-splitting rules are skipped for zsh, which doesn't split
unquoted variables by default. A file whose shebang names a
non-shell interpreter (python, perl, fish, ...) is skipped rather
than misread.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| `rm-rf-variable` | error | `rm -rf "$DIR/"` where DIR could be unset or empty, turning the delete loose on `/` or the current tree (`${DIR:?}` and `${DIR:-/safe}` are recognized as guarded) |
| `rm-rf-root` | error | `rm -rf /`, `/*`, `~`, or `"$HOME"` |
| `same-file-redirect` | error | `sort file > file`: the shell truncates the file before the command reads it |
| `crlf-shebang` | error | CRLF line endings: the kernel looks for an interpreter named `/bin/bash\r` and the script dies before line 2 |
| `unquoted-variable` | warning | Unquoted `$var` subject to word splitting and globbing (not flagged in `[[ ]]`, assignments, `case` subjects, or arithmetic, where splitting doesn't happen) |
| `unquoted-command-substitution` | warning | Unquoted `$(...)` output splitting on whitespace |
| `cd-without-check` | warning | `cd` with no `\|\| exit`, no `&&`, and no `set -e`: failure means the rest of the script runs in the wrong directory |
| `local-masks-exit` | warning | `local x=$(...)`: local returns its own status, so the command's failure is invisible to `$?` and `set -e` |
| `dollar-question-clobbered` | warning | `$?` read after an `echo`/`printf` already overwrote it, so it always reads 0 |
| `dollar-star` | warning | `"$*"` joining all arguments into one string; unquoted `$@`/`$*` splitting them |
| `for-over-ls` | warning | `for f in $(ls ...)`: filenames with spaces, newlines, or leading dashes get mangled; use a glob |
| `test-double-equals` | warning | `[ "$a" == "$b" ]` in a POSIX sh script: `==` is a bashism, dash's `[` rejects it |
| `sh-bashism` | warning | `[[ ]]`, arrays, the `function` keyword, `source`, `&>`, `<<<`, process substitution, or `${var:offset}` in a script whose shebang says sh |
| `missing-shebang` | warning | No shebang (or not on line 1): whatever shell the caller uses decides what the script means |
| `sudo-redirect` | warning | `sudo cmd > /etc/...`: the redirect is opened by your shell, as you, before sudo runs |
| `trap-unquoted` | warning | `trap "... $var ..." EXIT`: double quotes expand when the trap is defined, not when it fires |
| `chmod-777` | warning | World-writable files: anyone can modify what later runs as you |
| `curl-pipe-shell` | warning | `curl ... \| sh`: runs whatever the server sends, sight unseen |
| `backticks` | info | `` `...` `` instead of `$(...)`: no clean nesting, different backslash rules |
| `echo-flags` | info | `echo -e` / `-n`: POSIX leaves both implementation-defined; `printf` is exact |
| `read-without-r` | info | `read var` mangling backslashes in the input |
| `no-errexit` | info | A longer script with neither `set -e` nor any explicit error handling, so a mid-script failure is silently ignored |

## Limitations

Honest ones, so you know where the edges are:

- It is not a shell parser. It scans line by line with a
  quote-aware tokenizer: single and double quotes, command
  substitution, arithmetic, `[[ ]]`, comments, line continuations,
  multi-line quoted strings, and heredoc bodies are tracked, which
  keeps false positives low, but exotic constructs (heredocs inside
  multi-line command substitutions, `eval`, functions defined
  across weird line breaks) can fool it in either direction.
- It is not ShellCheck and doesn't try to be. Whole categories of
  real bugs are out of scope: unused variables, quoting inside
  `[[ =~ ]]` regexes, `find -exec` pitfalls, and so on. Run
  ShellCheck too; seriously.
- `set -e` anywhere in the file counts as error handling for the
  whole file, even if it's inside a function or a subshell where it
  wouldn't protect the `cd` being checked. Likewise, one `||`
  anywhere suppresses the `no-errexit` note.
- It can't know whether a variable is actually set, whether a
  directory exists, or whether a script is meant to be sourced
  rather than executed (sourced files will get a `missing-shebang`
  warning they may not deserve). It flags the shape of the trap;
  whether it's live in your script is your call.
- Only `*.sh` files are picked up when scanning a directory.
  Extensionless scripts have to be named explicitly.

## Development

```bash
python3 -m unittest discover -s tests -v
```

MIT licensed.
