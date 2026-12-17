import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from shell_traps import main, scan_text  # noqa: E402

BASH = "#!/bin/bash\nset -e\n"
BASH_NO_E = "#!/bin/bash\n"
SH = "#!/bin/sh\nset -e\n"


def codes(source, header=BASH):
    return [f.code for f in scan_text(header + source)]


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class UnquotedVariable(unittest.TestCase):
    def test_unquoted_flagged(self):
        self.assertIn("unquoted-variable", codes("cp $src dest\n"))

    def test_braced_unquoted_flagged(self):
        self.assertIn("unquoted-variable",
                      codes("cp ${src} dest\n"))

    def test_quoted_ok(self):
        self.assertNotIn("unquoted-variable",
                         codes('cp "$src" dest\n'))

    def test_single_quoted_ok(self):
        self.assertNotIn("unquoted-variable",
                         codes("echo '$src'\n"))

    def test_assignment_rhs_ok(self):
        self.assertNotIn("unquoted-variable", codes("dst=$src\n"))

    def test_export_assignment_ok(self):
        self.assertNotIn("unquoted-variable",
                         codes("export DST=$src\n"))

    def test_double_bracket_ok(self):
        self.assertNotIn("unquoted-variable",
                         codes("if [[ $x == y ]]; then echo ok; fi\n"))

    def test_single_bracket_flagged(self):
        self.assertIn("unquoted-variable",
                      codes("if [ $x = y ]; then echo ok; fi\n"))

    def test_arithmetic_ok(self):
        self.assertNotIn("unquoted-variable",
                         codes("total=$(( $a + $b ))\n"))

    def test_arith_command_ok(self):
        self.assertNotIn("unquoted-variable",
                         codes("if (( $count > 3 )); then echo hi; fi\n"))

    def test_case_subject_ok(self):
        src = 'case $mode in\n  fast) echo f ;;\nesac\n'
        self.assertNotIn("unquoted-variable", codes(src))

    def test_special_vars_ok(self):
        self.assertNotIn("unquoted-variable",
                         codes("echo $? $$ $#\n"))

    def test_positional_flagged(self):
        self.assertIn("unquoted-variable", codes("cp $1 dest\n"))

    def test_comment_ignored(self):
        self.assertNotIn("unquoted-variable",
                         codes("echo hi # cp $src dest\n"))

    def test_escaped_dollar_ok(self):
        self.assertNotIn("unquoted-variable",
                         codes("echo \\$src\n"))

    def test_zsh_does_not_split(self):
        self.assertNotIn("unquoted-variable",
                         codes("cp $src dest\n",
                               header="#!/bin/zsh\nset -e\n"))


class RmRfVariable(unittest.TestCase):
    def test_quoted_var_slash(self):
        self.assertIn("rm-rf-variable",
                      codes('rm -rf "$BUILD_DIR/"\n'))

    def test_unquoted_var(self):
        self.assertIn("rm-rf-variable", codes("rm -rf $DIR\n"))

    def test_split_flags(self):
        self.assertIn("rm-rf-variable", codes("rm -r -f ${DIR}/x\n"))

    def test_long_flags(self):
        self.assertIn("rm-rf-variable",
                      codes("rm --recursive --force $DIR\n"))

    def test_sudo_rm(self):
        self.assertIn("rm-rf-variable", codes("sudo rm -rf $DIR\n"))

    def test_guarded_var_ok(self):
        self.assertNotIn("rm-rf-variable",
                         codes('rm -rf "${DIR:?}/"\n'))

    def test_default_var_ok(self):
        self.assertNotIn("rm-rf-variable",
                         codes('rm -rf "${DIR:-/tmp/build}/"\n'))

    def test_literal_path_ok(self):
        self.assertNotIn("rm-rf-variable",
                         codes("rm -rf /tmp/build\n"))

    def test_rm_without_force_ok(self):
        self.assertNotIn("rm-rf-variable", codes("rm -r $DIR\n"))

    def test_root_flagged(self):
        self.assertIn("rm-rf-root", codes("rm -rf /\n"))

    def test_home_flagged(self):
        self.assertIn("rm-rf-root", codes('rm -rf "$HOME"\n'))


class CdWithoutCheck(unittest.TestCase):
    def test_bare_cd_flagged(self):
        self.assertIn("cd-without-check",
                      codes("cd /srv/app\nmake\n", header=BASH_NO_E))

    def test_cd_or_exit_ok(self):
        self.assertNotIn("cd-without-check",
                         codes("cd /srv/app || exit 1\nmake\n",
                               header=BASH_NO_E))

    def test_cd_and_ok(self):
        self.assertNotIn("cd-without-check",
                         codes("cd /srv/app && make\n",
                               header=BASH_NO_E))

    def test_set_e_ok(self):
        self.assertNotIn("cd-without-check", codes("cd /srv/app\n"))

    def test_if_cd_ok(self):
        self.assertNotIn(
            "cd-without-check",
            codes("if cd /srv/app; then make; fi\n",
                  header=BASH_NO_E))

    def test_shebang_dash_e_ok(self):
        self.assertNotIn("cd-without-check",
                         codes("cd /srv/app\n",
                               header="#!/bin/bash -e\n"))


class LocalMasksExit(unittest.TestCase):
    def test_local_cmdsub_flagged(self):
        self.assertIn("local-masks-exit",
                      codes("f() {\n  local v=$(cat VERSION)\n}\n"))

    def test_local_quoted_cmdsub_flagged(self):
        self.assertIn("local-masks-exit",
                      codes('f() {\n  local v="$(cat VERSION)"\n}\n'))

    def test_declare_then_assign_ok(self):
        src = "f() {\n  local v\n  v=$(cat VERSION)\n}\n"
        self.assertNotIn("local-masks-exit", codes(src))

    def test_plain_local_ok(self):
        self.assertNotIn("local-masks-exit",
                         codes("f() {\n  local v=1\n}\n"))


class DollarQuestion(unittest.TestCase):
    def test_after_echo_flagged(self):
        src = 'make\necho "done"\necho "rc=$?"\n'
        self.assertIn("dollar-question-clobbered", codes(src))

    def test_same_line_flagged(self):
        self.assertIn("dollar-question-clobbered",
                      codes('make; echo done; echo "rc=$?"\n'))

    def test_immediate_ok(self):
        self.assertNotIn("dollar-question-clobbered",
                         codes('make\necho "rc=$?"\n'))

    def test_saved_ok(self):
        src = 'make\nrc=$?\necho "rc=$rc"\n'
        self.assertNotIn("dollar-question-clobbered", codes(src))

    def test_or_echo_ok(self):
        # echo may never have run, so $? can still be make's.
        self.assertNotIn("dollar-question-clobbered",
                         codes('make || echo "rc=$?"\n'))


class DollarStar(unittest.TestCase):
    def test_quoted_star_flagged(self):
        self.assertIn("dollar-star", codes('./run.sh "$*"\n'))

    def test_unquoted_at_flagged(self):
        self.assertIn("dollar-star", codes("./run.sh $@\n"))

    def test_quoted_at_ok(self):
        self.assertNotIn("dollar-star", codes('./run.sh "$@"\n'))

    def test_star_in_string_ok(self):
        self.assertNotIn("dollar-star",
                         codes('echo "args were $*"\n'))


class ForOverLs(unittest.TestCase):
    def test_flagged(self):
        self.assertIn("for-over-ls",
                      codes("for f in $(ls uploads); do echo \"$f\"; "
                            "done\n"))

    def test_backtick_ls_flagged(self):
        self.assertIn("for-over-ls",
                      codes("for f in `ls`; do echo \"$f\"; done\n"))

    def test_glob_ok(self):
        src = 'for f in uploads/*; do echo "$f"; done\n'
        self.assertNotIn("for-over-ls", codes(src))


class Backticks(unittest.TestCase):
    def test_flagged(self):
        self.assertIn("backticks", codes("stamp=`date +%s`\n"))

    def test_dollar_paren_ok(self):
        self.assertNotIn("backticks", codes("stamp=$(date +%s)\n"))

    def test_single_quoted_ok(self):
        self.assertNotIn("backticks", codes("echo '`date`'\n"))


class UnquotedCommandSubstitution(unittest.TestCase):
    def test_flagged(self):
        self.assertIn("unquoted-command-substitution",
                      codes("echo $(cat names.txt)\n"))

    def test_quoted_ok(self):
        self.assertNotIn("unquoted-command-substitution",
                         codes('echo "$(cat names.txt)"\n'))

    def test_assignment_ok(self):
        self.assertNotIn("unquoted-command-substitution",
                         codes("names=$(cat names.txt)\n"))


class ShBashisms(unittest.TestCase):
    def test_double_bracket_in_sh(self):
        self.assertIn("sh-bashism",
                      codes("[[ -d /tmp ]] && echo yes\n", header=SH))

    def test_double_bracket_in_bash_ok(self):
        self.assertNotIn("sh-bashism",
                         codes("[[ -d /tmp ]] && echo yes\n"))

    def test_array_in_sh(self):
        self.assertIn("sh-bashism",
                      codes("items=(a b c)\n", header=SH))

    def test_function_keyword_in_sh(self):
        self.assertIn("sh-bashism",
                      codes("function deploy {\n  echo hi\n}\n",
                            header=SH))

    def test_source_in_sh(self):
        self.assertIn("sh-bashism",
                      codes("source ./lib.sh\n", header=SH))

    def test_dot_in_sh_ok(self):
        self.assertNotIn("sh-bashism",
                         codes(". ./lib.sh\n", header=SH))

    def test_amp_redirect_in_sh(self):
        self.assertIn("sh-bashism",
                      codes("make &> build.log\n", header=SH))

    def test_herestring_in_sh(self):
        self.assertIn("sh-bashism",
                      codes('grep x <<< "xyz"\n', header=SH))

    def test_test_double_equals_in_sh(self):
        self.assertIn("test-double-equals",
                      codes('if [ "$a" == "$b" ]; then echo eq; fi\n',
                            header=SH))

    def test_test_double_equals_in_bash_ok(self):
        self.assertNotIn(
            "test-double-equals",
            codes('if [ "$a" == "$b" ]; then echo eq; fi\n'))

    def test_single_equals_in_sh_ok(self):
        self.assertNotIn("test-double-equals",
                         codes('if [ "$a" = "$b" ]; then echo eq; '
                               'fi\n', header=SH))


class EchoFlags(unittest.TestCase):
    def test_echo_e_flagged(self):
        self.assertIn("echo-flags", codes('echo -e "a\\tb"\n'))

    def test_echo_n_flagged(self):
        self.assertIn("echo-flags", codes('echo -n "prompt: "\n'))

    def test_plain_echo_ok(self):
        self.assertNotIn("echo-flags", codes('echo "hello"\n'))

    def test_dash_in_text_ok(self):
        self.assertNotIn("echo-flags", codes('echo "-n is a flag"\n'))


class ShebangAndEndings(unittest.TestCase):
    def test_missing_shebang(self):
        found = [f.code for f in scan_text("echo hello\n")]
        self.assertIn("missing-shebang", found)

    def test_shebang_present_ok(self):
        self.assertNotIn("missing-shebang", codes("echo hello\n"))

    def test_late_shebang(self):
        found = scan_text("\n#!/bin/bash\necho hello\n")
        self.assertIn("missing-shebang", [f.code for f in found])

    def test_crlf_shebang(self):
        found = scan_text("#!/bin/bash\r\necho hello\r\n")
        self.assertIn("crlf-shebang", [f.code for f in found])

    def test_lf_ok(self):
        self.assertNotIn("crlf-shebang", codes("echo hello\n"))

    def test_env_shebang(self):
        self.assertNotIn("missing-shebang",
                         codes("echo hello\n",
                               header="#!/usr/bin/env bash\nset -e\n"))

    def test_python_script_skipped(self):
        found = scan_text("#!/usr/bin/env python3\nx = $not_shell\n")
        self.assertEqual(found, [])

    def test_empty_file_ok(self):
        self.assertEqual(scan_text(""), [])


class NoErrexit(unittest.TestCase):
    LONG = "make\ncp a b\ncp c d\ntar cf x.tar d\nscp x.tar host:\n"

    def test_long_script_flagged(self):
        self.assertIn("no-errexit", codes(self.LONG,
                                          header=BASH_NO_E))

    def test_set_e_ok(self):
        self.assertNotIn("no-errexit", codes(self.LONG))

    def test_short_script_ok(self):
        self.assertNotIn("no-errexit",
                         codes("make\ncp a b\n", header=BASH_NO_E))

    def test_explicit_handling_ok(self):
        src = ("make || exit 1\ncp a b\ncp c d\ntar cf x.tar d\n"
               "scp x.tar host:\n")
        self.assertNotIn("no-errexit", codes(src, header=BASH_NO_E))


class SameFileRedirect(unittest.TestCase):
    def test_sort_same_file(self):
        self.assertIn("same-file-redirect",
                      codes("sort names.txt > names.txt\n"))

    def test_temp_file_ok(self):
        self.assertNotIn("same-file-redirect",
                         codes("sort names.txt > names.tmp\n"))

    def test_append_ok(self):
        self.assertNotIn("same-file-redirect",
                         codes("sort names.txt >> names.txt\n"))

    def test_echo_to_file_ok(self):
        self.assertNotIn("same-file-redirect",
                         codes("echo names.txt > names.txt\n"))


class SudoRedirect(unittest.TestCase):
    def test_flagged(self):
        self.assertIn("sudo-redirect",
                      codes("sudo cp app.conf > /etc/app.conf\n"))

    def test_sudo_tee_ok(self):
        self.assertNotIn("sudo-redirect",
                         codes("cp app.conf | sudo tee /etc/app.conf\n"))

    def test_dev_null_ok(self):
        self.assertNotIn("sudo-redirect",
                         codes("sudo make install > /dev/null\n"))


class TrapUnquoted(unittest.TestCase):
    def test_double_quoted_flagged(self):
        self.assertIn("trap-unquoted",
                      codes('trap "rm -rf $TMP" EXIT\n'))

    def test_single_quoted_ok(self):
        self.assertNotIn("trap-unquoted",
                         codes("trap 'rm -rf \"$TMP\"' EXIT\n"))

    def test_no_variable_ok(self):
        self.assertNotIn("trap-unquoted",
                         codes('trap "echo bye" EXIT\n'))


class SecurityWarnings(unittest.TestCase):
    def test_chmod_777(self):
        self.assertIn("chmod-777", codes("chmod 777 shared/\n"))

    def test_chmod_755_ok(self):
        self.assertNotIn("chmod-777", codes("chmod 755 run.sh\n"))

    def test_curl_pipe_sh(self):
        self.assertIn("curl-pipe-shell",
                      codes("curl -fsSL https://example.com/i.sh "
                            "| sh\n"))

    def test_wget_pipe_bash(self):
        self.assertIn("curl-pipe-shell",
                      codes("wget -qO- https://example.com/i.sh "
                            "| bash\n"))

    def test_curl_to_file_ok(self):
        self.assertNotIn("curl-pipe-shell",
                         codes("curl -fsSLO https://example.com/i.sh\n"))


class ReadWithoutR(unittest.TestCase):
    def test_flagged(self):
        self.assertIn("read-without-r",
                      codes("while read line; do echo \"$line\"; "
                            "done < f.txt\n"))

    def test_read_r_ok(self):
        self.assertNotIn("read-without-r",
                         codes("while IFS= read -r line; do "
                               "echo \"$line\"; done < f.txt\n"))

    def test_read_single_char_ok(self):
        self.assertNotIn("read-without-r", codes("read -n 1 key\n"))


class ScannerEdges(unittest.TestCase):
    def test_heredoc_body_skipped(self):
        src = ("cat <<EOF\n"
               "rm -rf $DIR and cp $src dest\n"
               "EOF\n")
        found = codes(src)
        self.assertNotIn("rm-rf-variable", found)
        self.assertNotIn("unquoted-variable", found)

    def test_quoted_heredoc_delimiter(self):
        src = "cat <<'EOF'\n$unquoted\nEOF\n"
        self.assertNotIn("unquoted-variable", codes(src))

    def test_line_continuation(self):
        src = "cd /srv/app \\\n  || exit 1\nmake\n"
        self.assertNotIn("cd-without-check",
                         codes(src, header=BASH_NO_E))

    def test_multiline_double_quotes(self):
        src = 'msg="first line\nsecond $line"\necho "$msg"\n'
        self.assertNotIn("unquoted-variable", codes(src))

    def test_finding_line_numbers(self):
        found = scan_text(BASH + "echo ok\ncp $src dest\n")
        var = [f for f in found if f.code == "unquoted-variable"]
        self.assertEqual(var[0].line, 4)

    def test_clean_script_no_findings(self):
        src = ('name="$1"\n'
               'cd /srv/app || exit 1\n'
               'cp "$name" "backup/$name"\n'
               'echo "done"\n')
        self.assertEqual(codes(src), [])


class Cli(unittest.TestCase):
    def _write(self, directory, name, text):
        path = os.path.join(directory, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_clean_file_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "ok.sh",
                               "#!/bin/bash\nset -e\necho hi\n")
            rc, out, _err = run_cli([path])
            self.assertEqual(rc, 0)
            self.assertIn("0 error(s), 0 warning(s)", out)

    def test_findings_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "bad.sh",
                               "#!/bin/bash\ncp $src dest\n")
            rc, out, _err = run_cli([path])
            self.assertEqual(rc, 1)
            self.assertIn("unquoted-variable", out)
            self.assertIn(path + ":2:", out)

    def test_info_only_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "info.sh",
                               "#!/bin/bash\nset -e\n"
                               "stamp=`date +%s`\n")
            rc, out, _err = run_cli([path])
            self.assertEqual(rc, 0)
            self.assertIn("backticks", out)

    def test_missing_file_exit_2(self):
        rc, _out, err = run_cli(["/nonexistent/nope.sh"])
        self.assertEqual(rc, 2)
        self.assertIn("no such file", err)

    def test_no_args_exit_2(self):
        with self.assertRaises(SystemExit) as caught:
            run_cli([])
        self.assertEqual(caught.exception.code, 2)

    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write(tmp, "a.sh", "#!/bin/bash\ncp $src dest\n")
            os.mkdir(os.path.join(tmp, "sub"))
            self._write(os.path.join(tmp, "sub"), "b.sh",
                        "#!/bin/bash\nset -e\necho hi\n")
            self._write(tmp, "notes.txt", "cp $src dest\n")
            rc, out, _err = run_cli([tmp])
            self.assertEqual(rc, 1)
            self.assertIn("2 file(s)", out)

    def test_stdin(self):
        rc, out, _err = run_cli(
            ["-"], stdin_text="#!/bin/bash\ncp $src dest\n")
        self.assertEqual(rc, 1)
        self.assertIn("<stdin>:2:", out)

    def test_json_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "bad.sh",
                               "#!/bin/bash\ncp $src dest\n")
            rc, out, _err = run_cli(["--format", "json", path])
            self.assertEqual(rc, 1)
            data = json.loads(out)
            self.assertEqual(data["files"], 1)
            finding = data["findings"][0]
            self.assertEqual(finding["code"], "unquoted-variable")
            self.assertEqual(finding["line"], 2)
            self.assertEqual(finding["severity"], "warning")
            self.assertEqual(data["summary"]["warning"], 1)

    def test_multiple_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = self._write(tmp, "a.sh",
                            "#!/bin/bash\nset -e\necho hi\n")
            b = self._write(tmp, "b.sh",
                            "#!/bin/bash\nset -e\necho yo\n")
            rc, out, _err = run_cli([a, b])
            self.assertEqual(rc, 0)
            self.assertIn("2 file(s)", out)


if __name__ == "__main__":
    unittest.main()
