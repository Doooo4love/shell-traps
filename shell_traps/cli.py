"""Scan shell scripts for the mistakes that don't error.

A shell script rarely stops where you think it stops. An unquoted
variable splits into three arguments, a ``cd`` fails and the script
cheerfully carries on in the wrong directory, ``rm -rf "$BUILD_DIR/"``
deletes from the root when BUILD_DIR was never set. None of these
raise an error when you write them; they just do something else.

shell-traps is a focused trap-finder for that class of bug. It is
not a full shell parser and not a ShellCheck replacement: it scans
line by line with a quote-aware tokenizer (single/double quotes,
command substitution, arithmetic, ``[[ ]]``, heredoc bodies and
comments are all tracked), which is enough to catch the traps below
with few false positives, and no more. Standard library only, and it
never executes the scripts it scans.
"""

import argparse
import json
import os
import re
import sys
from typing import List, NamedTuple, Optional, Tuple

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}

# Interpreters we understand. Anything else in a shebang (python,
# perl, fish, ...) means "not a shell script we can judge" and the
# file is skipped rather than misread.
SHELL_INTERPRETERS = {"sh", "bash", "dash", "ash", "ksh", "zsh", "mksh"}
POSIX_SH = {"sh", "dash", "ash"}  # /bin/sh is dash on Debian/Ubuntu

VAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}|"
                    r"([A-Za-z_][A-Za-z0-9_]*)|([0-9]))")
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
HEREDOC_RE = re.compile(r"<<(-)?[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
KEYWORDS = {"if", "then", "elif", "else", "while", "until", "do",
            "!", "{", "}", "time", "command", "builtin", "exec"}
CONDITION_KEYWORDS = {"if", "elif", "while", "until", "!"}
ASSIGN_COMMANDS = {"local", "export", "declare", "readonly",
                   "typeset", "env"}


class Finding(NamedTuple):
    file: str
    line: int
    severity: str  # "error", "warning" or "info"
    code: str
    message: str

    def __str__(self):
        return "%s:%d: %s %s: %s" % (self.file, self.line,
                                     self.severity, self.code,
                                     self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "severity": self.severity, "code": self.code,
                "message": self.message}


# ------------------------------------------------------------------
# Quote-aware line annotation.
#
# Every character of a logical line gets a context: "code" (plain
# shell code, where word splitting happens), "double" (inside double
# quotes), "single", "arith" (inside (( )) / $(( )), no splitting),
# "test" (inside [[ ]], no splitting), "param" (inside ${...}),
# "escaped" (backslash-escaped) or "comment". Rules then only fire
# in the contexts where the trap is real.
# ------------------------------------------------------------------

_FRAME_CTX = {"sq": "single", "dq": "double", "bt": "code",
              "cmd": "code", "arith": "arith", "param": "param",
              "test": "test"}


def _annotate(line):
    """Return (contexts, still_open) for one logical line."""
    ctx = ["code"] * len(line)
    stack = []  # frames are [kind, paren/brace depth]
    i = 0
    n = len(line)
    while i < n:
        top = stack[-1][0] if stack else None
        c = line[i]
        here = _FRAME_CTX[top] if top else "code"

        if top == "sq":
            ctx[i] = "single"
            if c == "'":
                stack.pop()
            i += 1
            continue

        # A # at the start of a word, outside quotes, is a comment.
        if (c == "#" and top in (None, "cmd", "bt")
                and (i == 0 or line[i - 1] in " \t;&|()")):
            for j in range(i, n):
                ctx[j] = "comment"
            break

        # Backslash escapes the next character everywhere except
        # inside single quotes (handled above).
        if c == "\\" and i + 1 < n:
            ctx[i] = ctx[i + 1] = "escaped"
            i += 2
            continue

        if top == "dq" and c == '"':
            ctx[i] = "double"
            stack.pop()
            i += 1
            continue
        if top == "bt" and c == "`":
            ctx[i] = "code"
            stack.pop()
            i += 1
            continue
        if top == "test" and line.startswith("]]", i) \
                and i > 0 and line[i - 1] in " \t" \
                and (i + 2 >= n or line[i + 2] in " \t;&|)"):
            ctx[i] = ctx[i + 1] = "test"
            stack.pop()
            i += 2
            continue

        # Expansions can start in most contexts.
        if c == "$" and i + 1 < n:
            nxt = line[i + 1]
            if nxt == "(" and line.startswith("((", i + 1):
                ctx[i] = ctx[i + 1] = ctx[i + 2] = here
                stack.append(["arith", 2])
                i += 3
                continue
            if nxt == "(":
                ctx[i] = ctx[i + 1] = here
                stack.append(["cmd", 1])
                i += 2
                continue
            if nxt == "{":
                ctx[i] = ctx[i + 1] = here
                stack.append(["param", 1])
                i += 2
                continue
            if nxt == "'" and top != "dq":
                ctx[i] = here
                ctx[i + 1] = "single"
                stack.append(["sq", 0])
                i += 2
                continue
            if nxt == '"' and top != "dq":
                ctx[i] = here
                ctx[i + 1] = "double"
                stack.append(["dq", 0])
                i += 2
                continue

        if c == "'" and top != "dq":
            ctx[i] = "single"
            stack.append(["sq", 0])
            i += 1
            continue
        if c == '"' and top != "arith":
            ctx[i] = "double"
            stack.append(["dq", 0])
            i += 1
            continue
        if c == "`":
            ctx[i] = here
            stack.append(["bt", 0])
            i += 1
            continue

        # [[ ... ]] : no word splitting inside.
        if top in (None, "cmd", "bt") and line.startswith("[[", i) \
                and (i == 0 or line[i - 1] in " \t;&|(!") \
                and (i + 2 >= n or line[i + 2] in " \t"):
            ctx[i] = ctx[i + 1] = "test"
            stack.append(["test", 0])
            i += 2
            continue

        # (( ... )) arithmetic command: no word splitting inside.
        if top in (None, "cmd", "bt") and line.startswith("((", i):
            before = line[:i].rstrip()
            prev_word = re.search(r"([A-Za-z_]+)$", before)
            if (not before or before[-1] in ";&|(!"
                    or (prev_word and prev_word.group(1) in
                        ("if", "elif", "while", "until", "then", "do",
                         "else", "for", "!"))):
                ctx[i] = ctx[i + 1] = "arith"
                stack.append(["arith", 2])
                i += 2
                continue

        if top in ("cmd", "arith"):
            if c == "(":
                stack[-1][1] += 1
            elif c == ")":
                stack[-1][1] -= 1
                if stack[-1][1] <= 0:
                    ctx[i] = here
                    stack.pop()
                    i += 1
                    continue
        if top == "param":
            if c == "{":
                stack[-1][1] += 1
            elif c == "}":
                stack[-1][1] -= 1
                if stack[-1][1] <= 0:
                    ctx[i] = "param"
                    stack.pop()
                    i += 1
                    continue

        ctx[i] = here
        i += 1
    return ctx, bool(stack)


def _logical_lines(text):
    """Yield (start_line_number, logical_line) pairs.

    Joins backslash continuations and lines left open by an
    unclosed quote or command substitution, and skips heredoc
    bodies (their contents are data, not code).
    """
    physical = [ln[:-1] if ln.endswith("\r") else ln
                for ln in text.split("\n")]
    # A trailing newline produces a phantom empty last line.
    if physical and physical[-1] == "":
        physical.pop()
    idx = 0
    total = len(physical)
    while idx < total:
        start = idx + 1
        line = physical[idx]
        idx += 1
        # Backslash-newline continuations.
        while idx < total:
            stripped = line.rstrip()
            trailing = len(stripped) - len(stripped.rstrip("\\"))
            if trailing % 2 == 1 and stripped.endswith("\\"):
                line = stripped[:-1] + physical[idx]
                idx += 1
            else:
                break
        # Unclosed quote / substitution: keep joining.
        while idx < total:
            _ctx, still_open = _annotate(line)
            if not still_open:
                break
            line = line + " " + physical[idx]
            idx += 1
        yield start, line
        # Skip heredoc bodies started on this line.
        ctx, _open = _annotate(line)
        for m in HEREDOC_RE.finditer(line):
            if ctx[m.start()] != "code":
                continue
            if line.startswith("<<<", m.start()):
                continue  # here-string, no body follows
            delimiter = m.group(3)
            strip_tabs = bool(m.group(1))
            while idx < total:
                body = physical[idx]
                idx += 1
                candidate = body.lstrip("\t") if strip_tabs else body
                if candidate.strip() == delimiter:
                    break


# ------------------------------------------------------------------
# Segments and tokens.
# ------------------------------------------------------------------

def _segments(line, ctx):
    """Split a line on ; && || | |& & at code level.

    Returns [(start, end, separator_after)] with offsets into line.
    """
    segs = []
    start = 0
    i = 0
    n = len(line)
    while i < n:
        if ctx[i] == "code":
            two = line[i:i + 2]
            if two in ("&&", "||", "|&"):
                segs.append((start, i, two))
                i += 2
                start = i
                continue
            c = line[i]
            if c in ";|":
                segs.append((start, i, c))
                i += 1
                start = i
                continue
            if c == "&" and not line.startswith("&>", i) \
                    and (i == 0 or line[i - 1] not in "<>"):
                segs.append((start, i, "&"))
                i += 1
                start = i
                continue
        i += 1
    segs.append((start, n, None))
    return segs


class _Token(NamedTuple):
    start: int
    end: int
    text: str


_REDIRECT_RE = re.compile(r"&>>|&>|>>|>&|>\||<<<|<<|<&|<>|>|<")


def _tokens(line, ctx, start, end):
    """Whitespace-split a segment, keeping redirect operators apart."""
    toks = []
    i = start
    while i < end:
        if ctx[i] == "comment":
            break
        if line[i] in " \t" and ctx[i] in ("code", "test", "arith"):
            i += 1
            continue
        if ctx[i] == "code" and (line[i] in "<>"
                                 or line.startswith("&>", i)):
            m = _REDIRECT_RE.match(line, i)
            if m:
                toks.append(_Token(i, m.end(), m.group(0)))
                i = m.end()
                continue
        tok_start = i
        while i < end:
            if line[i] in " \t" and ctx[i] in ("code", "test",
                                               "arith"):
                break
            if ctx[i] == "comment":
                break
            if ctx[i] == "code" and line[i] in "<>":
                break
            i += 1
        if i > tok_start:
            toks.append(_Token(tok_start, i, line[tok_start:i]))
    return toks


def _unquote(text):
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


class _Segment(NamedTuple):
    start: int
    end: int
    sep_after: Optional[str]
    tokens: List[_Token]
    command: Optional[_Token]      # effective command (sudo skipped)
    args: List[_Token]
    condition: bool                 # if/while/until/! guards it
    assign_tokens: List[_Token]     # NAME=value words that don't split


def _parse_segment(line, ctx, start, end, sep_after):
    toks = _tokens(line, ctx, start, end)
    assign_tokens = []
    condition = False
    idx = 0
    while idx < len(toks):
        word = toks[idx].text.lstrip("({")
        if word in KEYWORDS:
            if word in CONDITION_KEYWORDS:
                condition = True
            idx += 1
            continue
        if ASSIGN_RE.match(word):
            assign_tokens.append(toks[idx])
            idx += 1
            continue
        break
    command = toks[idx] if idx < len(toks) else None
    args = toks[idx + 1:] if command is not None else []
    if command is not None:
        name = command.text.lstrip("({")
        if name in ASSIGN_COMMANDS:
            assign_tokens.extend(
                t for t in args if ASSIGN_RE.match(t.text))
        if name == "sudo":
            # The real command follows sudo's own flags.
            j = 0
            while j < len(args) and args[j].text.startswith("-") \
                    and args[j].text != "-":
                flag = args[j].text
                j += 1
                if flag in ("-u", "-g", "-h", "-p", "-C", "-T"):
                    j += 1  # these take an argument
            if j < len(args):
                command = args[j]
                args = args[j + 1:]
    return _Segment(start, end, sep_after, toks, command, args,
                    condition, assign_tokens)


def _command_name(seg):
    if seg.command is None:
        return None
    return seg.command.text.lstrip("({").rstrip(")}")


# ------------------------------------------------------------------
# The scan itself.
# ------------------------------------------------------------------

def _parse_shebang(first_line):
    """Return (interpreter, errexit_from_shebang) or (None, False)."""
    if not first_line.startswith("#!"):
        return None, False
    parts = first_line[2:].strip().split()
    if not parts:
        return None, False
    interp = os.path.basename(parts[0])
    rest = parts[1:]
    if interp == "env":
        rest = [p for p in rest if not p.startswith("-")
                and "=" not in p]
        if not rest:
            return None, False
        interp = os.path.basename(rest[0])
        rest = rest[1:]
    errexit = any(p.startswith("-") and "e" in p[1:] and
                  not p.startswith("--") for p in rest)
    return interp, errexit


def scan_text(text, filename="<stdin>"):
    """Scan shell script source text; return a list of Findings."""
    findings = []

    def add(line, severity, code, message):
        findings.append(Finding(filename, line, severity, code,
                                message))

    if not text.strip():
        return findings

    raw_lines = text.split("\n")
    first = raw_lines[0]
    interp, shebang_errexit = _parse_shebang(first.rstrip("\r"))
    if interp is not None and interp not in SHELL_INTERPRETERS:
        return findings  # python/perl/fish/...: not ours to judge

    # --- shebang and line endings ---------------------------------
    has_crlf = "\r\n" in text
    if interp is None:
        late = any(ln.startswith("#!") for ln in raw_lines[1:6])
        if late:
            add(1, "warning", "missing-shebang",
                "the shebang is not on the first line, so the kernel "
                "ignores it and whatever shell happens to run this "
                "decides what it means -- move #! to line 1")
        else:
            add(1, "warning", "missing-shebang",
                "no shebang line: run directly, this falls back to "
                "whatever shell the caller uses (often /bin/sh, not "
                "bash), so bash features may fail or mean something "
                "else -- add #!/bin/bash or #!/bin/sh as line 1")
    if has_crlf and interp is not None:
        add(1, "error", "crlf-shebang",
            "CRLF line endings: the kernel reads the interpreter as "
            "'%s\\r' and the script dies with 'bad interpreter: "
            "No such file or directory' before line 2 -- convert "
            "the file to LF endings" % first.rstrip("\r").strip())
    elif has_crlf:
        add(1, "warning", "crlf-shebang",
            "CRLF line endings: stray carriage returns end up "
            "inside variable values and command names ('cd /tmp\\r' "
            "is a different directory) -- convert the file to LF "
            "endings")

    is_posix_sh = interp in POSIX_SH
    is_zsh = interp == "zsh"
    splits_words = not is_zsh  # zsh does not word-split by default

    lines = list(_logical_lines(text))

    # set -e anywhere (first occurrence wins for cd guarding).
    errexit_line = 1 if shebang_errexit else None
    for lineno, line in lines:
        ctx, _o = _annotate(line)
        code = "".join(ch if ctx[i] != "comment" else " "
                       for i, ch in enumerate(line))
        if re.search(r"(?:^|[;&|]\s*)set\s+(?:-[a-zA-Z]*e\b|"
                     r"-o\s+errexit\b)", code):
            if errexit_line is None:
                errexit_line = lineno
            break

    command_lines = 0
    has_error_handling = False
    prev_last_command = None  # command word ending the previous line

    for lineno, line in lines:
        if lineno == 1 and interp is not None:
            continue
        ctx, _o = _annotate(line)
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        segs = [_parse_segment(line, ctx, s, e, sep)
                for (s, e, sep) in _segments(line, ctx)]
        segs = [s for s in segs if s.tokens]
        if not segs:
            continue
        for seg in segs:
            name = _command_name(seg)
            if name and name not in ("echo", "printf", ":", "true",
                                     "set", "export", "local"):
                command_lines += 1
            if seg.sep_after == "||":
                has_error_handling = True

        suppressed_ranges = []  # (start, end) already reported

        # --- rm -rf with a variable that could be empty ----------
        for seg in segs:
            if _command_name(seg) != "rm":
                continue
            flags = ""
            long_flags = set()
            rm_args = []
            seen_dashdash = False
            for tok in seg.args:
                if seen_dashdash:
                    rm_args.append(tok)
                elif tok.text == "--":
                    seen_dashdash = True
                elif tok.text.startswith("--"):
                    long_flags.add(tok.text)
                elif tok.text.startswith("-") and len(tok.text) > 1 \
                        and not rm_args:
                    flags += tok.text[1:]
                else:
                    rm_args.append(tok)
            recursive = "r" in flags or "R" in flags \
                or "--recursive" in long_flags
            force = "f" in flags or "--force" in long_flags
            if not (recursive and force):
                continue
            for tok in rm_args:
                arg = _unquote(tok.text)
                if arg in ("/", "/*", "~", "~/", "$HOME", "${HOME}"):
                    add(lineno, "error", "rm-rf-root",
                        "rm -rf %s deletes %s recursively with no "
                        "prompt and no undo; if this is really "
                        "intended it deserves a comment saying why"
                        % (arg, "the whole filesystem" if arg[0] == "/"
                           else "your entire home directory"))
                    suppressed_ranges.append((tok.start, tok.end))
                    continue
                m = re.match(r"\$(?:\{([A-Za-z_]\w*)([^}]*)\}|"
                             r"([A-Za-z_]\w*))", arg)
                if not m:
                    continue
                var = m.group(1) or m.group(3)
                suffix = m.group(2) or ""
                # ${VAR:?} aborts when unset; ${VAR:-/safe} and
                # ${VAR:=/safe} substitute a non-empty default.
                if suffix.startswith(":?") or suffix.startswith("?"):
                    continue
                default = re.match(r":?[-=](.+)", suffix)
                if default and default.group(1).strip("\"'"):
                    continue
                add(lineno, "error", "rm-rf-variable",
                    "rm -rf on $%s: if %s is unset or empty this "
                    "becomes 'rm -rf %s' and deletes from there "
                    "instead -- guard it with ${%s:?} or check it "
                    "is non-empty first"
                    % (var, var,
                       "/" if arg[m.end():].startswith("/") else
                       "(nothing, or the current directory's "
                       "contents via a following glob)", var))
                suppressed_ranges.append((tok.start, tok.end))

        # --- unquoted variables / command substitution -----------
        assign_ranges = [(t.start, t.end) for seg in segs
                         for t in seg.assign_tokens]

        def _in_ranges(pos, ranges):
            return any(s <= pos < e for (s, e) in ranges)

        if splits_words:
            seen_vars = set()
            for m in VAR_RE.finditer(line):
                if ctx[m.start()] != "code":
                    continue
                var = m.group(1) or m.group(2) or m.group(3)
                if var == "0" or var in seen_vars:
                    continue
                if _in_ranges(m.start(), assign_ranges):
                    continue
                if _in_ranges(m.start(), suppressed_ranges):
                    continue
                seg = next((s for s in segs
                            if s.start <= m.start() < s.end), None)
                if seg is None:
                    continue
                if _command_name(seg) == ":":
                    continue
                # case $subject in ... : the subject doesn't split.
                if _command_name(seg) == "case" and len(seg.tokens) > 1 \
                        and seg.tokens[1].start <= m.start() \
                        < seg.tokens[1].end:
                    continue
                # <<< $var : here-strings don't split either.
                herestring = line.rfind("<<<", seg.start, m.start())
                if herestring != -1 and ctx[herestring] == "code":
                    continue
                seen_vars.add(var)
                add(lineno, "warning", "unquoted-variable",
                    "unquoted $%s is word-split and glob-expanded: "
                    "a value with spaces becomes several arguments, "
                    "a value like *.log expands to filenames, and "
                    "an empty value vanishes entirely, shifting "
                    "the remaining arguments -- write \"$%s\" "
                    "unless splitting is the point" % (var, var))

            for m in re.finditer(r"\$\(", line):
                if ctx[m.start()] != "code":
                    continue
                if line.startswith("((", m.start() + 1):
                    continue  # arithmetic, no splitting
                if _in_ranges(m.start(), assign_ranges):
                    continue
                seg = next((s for s in segs
                            if s.start <= m.start() < s.end), None)
                if seg is None or _command_name(seg) == ":":
                    continue
                if _command_name(seg) == "case" and len(seg.tokens) > 1 \
                        and seg.tokens[1].start <= m.start() \
                        < seg.tokens[1].end:
                    continue
                if _command_name(seg) == "for" and re.match(
                        r"\$\(\s*ls\b", line[m.start():]):
                    continue  # reported as for-over-ls below
                add(lineno, "warning", "unquoted-command-substitution",
                    "unquoted $(...) output is word-split and "
                    "glob-expanded, so filenames or values with "
                    "spaces break into pieces and empty output "
                    "disappears -- quote it: \"$(...)\"")
                break  # one per line is enough

        # --- "$*" and unquoted $@ / $* ---------------------------
        star = re.search(r'"\$(?:\*|\{\*\})"', line)
        if star and ctx[star.start()] == "double":
            add(lineno, "warning", "dollar-star",
                "\"$*\" joins all positional parameters into ONE "
                "string separated by the first character of IFS, "
                "so a wrapper script passes its arguments on as a "
                "single mangled argument -- \"$@\" keeps them "
                "separate")
        elif splits_words and re.search(r"\$(?:[@*]|\{[@*]\})", line):
            for m in re.finditer(r"\$(?:[@*]|\{[@*]\})", line):
                if ctx[m.start()] == "code":
                    add(lineno, "warning", "dollar-star",
                        "unquoted %s word-splits every argument, so "
                        "an argument containing a space arrives as "
                        "two -- \"$@\" passes arguments through "
                        "exactly" % m.group(0))
                    break

        # --- for f in $(ls ...) -----------------------------------
        for_ls = re.search(r"\bfor\s+[A-Za-z_]\w*\s+in\s+.*?"
                           r"(?:\$\(\s*ls\b|`\s*ls\b)", line)
        if for_ls and ctx[for_ls.start()] == "code":
            add(lineno, "warning", "for-over-ls",
                "looping over $(ls ...) splits filenames on "
                "whitespace and mangles names with newlines or "
                "leading dashes, and ls output format varies -- "
                "use a glob instead: for f in ./*; do [ -e \"$f\" ] "
                "|| continue; ...")

        # --- backticks ---------------------------------------------
        for i, ch in enumerate(line):
            if ch == "`" and ctx[i] in ("code", "double"):
                add(lineno, "info", "backticks",
                    "backticks can't nest without escaping and "
                    "backslash handling inside them differs from "
                    "the rest of the shell, so `echo \\`date\\`` "
                    "style code breaks in surprising ways -- "
                    "$(...) nests cleanly")
                break

        # --- cd without a check ------------------------------------
        for seg in segs:
            if _command_name(seg) not in ("cd", "pushd"):
                continue
            if seg.condition or seg.sep_after in ("&&", "||", "|"):
                continue
            if errexit_line is not None and errexit_line < lineno:
                continue
            add(lineno, "warning", "cd-without-check",
                "if this cd fails (typo, missing mount, renamed "
                "directory) the script keeps running in the "
                "current directory, and every relative path after "
                "it -- including any rm -- hits the wrong place; "
                "use 'cd ... || exit 1' or set -e")

        # --- local x=$(...) masks the exit status ------------------
        for seg in segs:
            if _command_name(seg) not in ("local", "declare",
                                          "typeset", "readonly"):
                continue
            for tok in seg.args:
                if ASSIGN_RE.match(tok.text) and re.search(
                        r"=\"?\$\(|=`", tok.text):
                    add(lineno, "warning", "local-masks-exit",
                        "'%s %s' always succeeds: local returns its "
                        "own exit status, so a failing command "
                        "inside $() is invisible to $? and set -e "
                        "-- declare first, assign on the next line"
                        % (_command_name(seg),
                           tok.text.split("=")[0] + "=$(...)"))
                    break

        # --- $? read after echo/printf already overwrote it -------
        for pos, seg in enumerate(segs):
            if "$?" not in line[seg.start:seg.end]:
                continue
            # Only count $? that actually expands.
            expands = any(line.startswith("$?", i)
                          and ctx[i] in ("code", "double")
                          for i in range(seg.start, seg.end))
            if not expands:
                continue
            if pos > 0:
                if segs[pos - 1].sep_after not in (";", "&&", "&"):
                    continue
                prev_name = _command_name(segs[pos - 1])
            else:
                prev_name = prev_last_command
            if prev_name in ("echo", "printf"):
                add(lineno, "warning", "dollar-question-clobbered",
                    "$? here is the exit status of the %s just "
                    "before it, not of the command you meant to "
                    "check -- %s almost always succeeds, so this "
                    "reads 0; save the status first: cmd; rc=$?"
                    % (prev_name, prev_name))

        # --- sh bashisms -------------------------------------------
        if is_posix_sh or interp is None:
            for seg in segs:
                name = _command_name(seg)
                arg_texts = [t.text for t in seg.args]
                if name == "[" and "==" in arg_texts:
                    add(lineno, "warning", "test-double-equals",
                        "[ \"$a\" == \"$b\" ] is a bashism: POSIX "
                        "test only defines =, and dash's [ rejects "
                        "== outright ('unexpected operator') -- use "
                        "= inside [ ], or [[ ]] under bash")
                elif name == "test" and "==" in arg_texts:
                    add(lineno, "warning", "test-double-equals",
                        "test with == is a bashism: POSIX test only "
                        "defines =, and dash rejects == -- use =")
        if is_posix_sh:
            bashism = None
            code_text = "".join(line[i] if ctx[i] == "code" else " "
                                for i in range(len(line)))
            if "test" in ctx:
                bashism = "[[ ... ]]"
            elif re.search(r"\b[A-Za-z_]\w*=\(", code_text):
                bashism = "array assignment name=(...)"
            elif re.search(r"(?:^|[;&|]\s*)function\s+[A-Za-z_]",
                           code_text):
                bashism = "the 'function' keyword"
            elif any(_command_name(s) == "source" for s in segs):
                bashism = "'source' (POSIX sh spells it '.')"
            elif "&>" in code_text:
                bashism = "the &> redirect"
            elif "<<<" in code_text:
                bashism = "the <<< here-string"
            elif re.search(r"[<>]\(", code_text):
                bashism = "process substitution <(...)"
            elif (lambda m: m and ctx[m.start()] in
                  ("code", "double"))(
                      re.search(r"\$\{[A-Za-z_]\w*:\s*-?\d",
                                line)):
                bashism = "${var:offset} substring expansion"
            if bashism:
                add(lineno, "warning", "sh-bashism",
                    "%s is bash, but the shebang says %s: on systems "
                    "where /bin/sh is dash (Debian, Ubuntu) this "
                    "fails or behaves differently -- either change "
                    "the shebang to #!/bin/bash or rewrite it in "
                    "POSIX sh" % (bashism, interp))

        # --- echo -e / -n ------------------------------------------
        for seg in segs:
            if _command_name(seg) != "echo":
                continue
            for tok in seg.args:
                if re.fullmatch(r"-[neE]+", tok.text):
                    add(lineno, "info", "echo-flags",
                        "echo %s is not portable: POSIX leaves -n "
                        "and backslash escapes implementation-"
                        "defined, so dash, bash with xpg_echo, and "
                        "coreutils echo all print different things "
                        "-- printf does exactly what you wrote"
                        % tok.text)
                    break
                break  # only the first argument can be a flag

        # --- same-file redirect ------------------------------------
        for seg in segs:
            if _command_name(seg) in ("echo", "printf", None):
                continue
            toks = seg.tokens
            for j, tok in enumerate(toks):
                if tok.text != ">" or j + 1 >= len(toks):
                    continue
                target = _unquote(toks[j + 1].text)
                if not target or "$" in target \
                        or target.startswith("/dev/"):
                    continue
                earlier = [_unquote(t.text) for t in toks[:j]]
                if target in earlier:
                    add(lineno, "error", "same-file-redirect",
                        "'> %s' truncates %s before the command "
                        "reads it -- the shell sets up redirections "
                        "first, so the input is already empty; "
                        "write to a temp file and mv it over"
                        % (target, target))

        # --- sudo with a redirect ----------------------------------
        for seg in segs:
            first = seg.tokens[0].text.lstrip("({") if seg.tokens \
                else ""
            # sudo may hide behind keywords/assignments; find it.
            names = [t.text.lstrip("({") for t in seg.tokens]
            if "sudo" not in names[:4]:
                continue
            toks = seg.tokens
            for j, tok in enumerate(toks):
                if tok.text in (">", ">>", "&>", "&>>") \
                        and j + 1 < len(toks):
                    target = _unquote(toks[j + 1].text)
                    if target.startswith("/dev/"):
                        continue
                    add(lineno, "warning", "sudo-redirect",
                        "the shell opens '%s %s' as YOU, before sudo "
                        "runs, so writing to a root-owned path "
                        "fails with permission denied even though "
                        "the command runs as root -- pipe through "
                        "'sudo tee %s' instead"
                        % (tok.text, target, target))
                    break

        # --- trap with a double-quoted handler ----------------------
        for seg in segs:
            if _command_name(seg) != "trap" or not seg.args:
                continue
            handler = seg.args[0].text
            if handler.startswith('"') and "$" in handler:
                add(lineno, "warning", "trap-unquoted",
                    "a double-quoted trap handler expands NOW, when "
                    "the trap is defined, not when it fires -- "
                    "variables in it are frozen at their current "
                    "values (and $? is whatever it is right here); "
                    "single-quote the handler so it expands at "
                    "trap time")

        # --- chmod 777 / curl | sh ----------------------------------
        for seg in segs:
            if _command_name(seg) != "chmod":
                continue
            for tok in seg.args:
                if _unquote(tok.text) in ("777", "0777", "a+rwx",
                                          "ugo+rwx", "o+w", "a+w"):
                    add(lineno, "warning", "chmod-777",
                        "chmod %s makes the file writable by every "
                        "user on the machine, so anyone can modify "
                        "what later runs as you (or as root) -- "
                        "grant the narrowest mode that works, "
                        "usually 755 for scripts and 644 for data"
                        % _unquote(tok.text))
                    break
        for pos, seg in enumerate(segs[:-1]):
            if _command_name(seg) in ("curl", "wget") \
                    and seg.sep_after in ("|", "|&"):
                nxt = segs[pos + 1]
                if _command_name(nxt) in ("sh", "bash", "zsh",
                                          "dash", "ksh"):
                    add(lineno, "warning", "curl-pipe-shell",
                        "piping a download straight into a shell "
                        "runs whatever the server (or a compromised "
                        "mirror, or a truncated transfer) sends, "
                        "with no chance to look at it first -- "
                        "download, read, then run")

        # --- read without -r ----------------------------------------
        for seg in segs:
            if _command_name(seg) != "read":
                continue
            letters = ""
            for tok in seg.args:
                if tok.text == "--":
                    break
                if tok.text.startswith("-") and len(tok.text) > 1 \
                        and tok.text[1].isalpha():
                    letters += tok.text[1:]
                else:
                    break
            if "r" not in letters and "n" not in letters \
                    and "N" not in letters:
                add(lineno, "info", "read-without-r",
                    "read without -r treats backslashes as escape "
                    "characters, so a path like C:\\new or a line "
                    "ending in \\ is silently mangled -- read -r "
                    "reads the line as-is")

        if segs:
            prev_last_command = _command_name(segs[-1])

    # --- no errexit, no explicit handling ---------------------------
    if errexit_line is None and command_lines >= 5 \
            and not has_error_handling:
        add(1, "info", "no-errexit",
            "no set -e and no explicit error handling: if a command "
            "in the middle fails, the script carries on as if it "
            "worked, and the exit status is whatever the last "
            "command happened to return -- set -e (plus set -u and "
            "pipefail under bash) makes failures stop the script")

    findings.sort(key=lambda f: (f.line, SEVERITY_RANK[f.severity],
                                 f.code))
    return findings


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.sh files, recursively."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs.sort()
                for name in sorted(names):
                    if name.endswith(".sh"):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("shell-traps: no *.sh files under %s"
                              % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append("shell-traps: %s: no such file or directory"
                          % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="shell-traps",
        description="Scan shell scripts for the mistakes that "
                    "don't error, they just do something else: "
                    "word splitting, empty-variable rm -rf, cd "
                    "that fails and keeps going, exit codes masked "
                    "by local. Exit code: 0 clean (info findings "
                    "don't count), 1 findings, 2 usage problems or "
                    "unreadable files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="shell scripts to scan; a directory is "
                             "scanned recursively for *.sh, and - "
                             "reads standard input")
    parser.add_argument("--format", choices=("text", "json"),
                        default="text", help="output format")
    parser.add_argument("--version", action="version",
                        version="shell-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one script, directory, or - "
                     "for stdin")

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = any("no such" in e for e in errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("shell-traps: %s: %s" % (path, exc.strerror or exc),
                  file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(found)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if args.format == "json":
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2))
    else:
        for finding in all_findings:
            print(finding)
        print("shell-traps: %d file(s), %d error(s), %d warning(s), "
              "%d info" % (scanned, counts["error"],
                           counts["warning"], counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
