#!/usr/bin/env python3
"""Test suite for the Python port of graudit.

Runs graudit.py as a subprocess and checks output formats and exit codes.
Usage: python3 tests/test_graudit.py
"""

import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GRAUDIT = os.path.join(ROOT, 'graudit.py')
SIGS = os.path.join(ROOT, 'signatures')

ESC = '\x1b['
SEPARATOR = '##############################################'


def run(args, targets=(), cwd=None, env=None, stdin=None):
    cmd = [GRAUDIT] + args + list(targets)
    full_env = dict(os.environ)
    full_env.pop('GRARGS', None)
    full_env.pop('GRDIR', None)
    if env:
        full_env.update(env)
    return subprocess.run(cmd, capture_output=True, text=True, cwd=cwd,
                          env=full_env, input=stdin)


class CorpusMixin:
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = cls.tmp.name
        with open(os.path.join(cls.dir, 'evil.php'), 'w') as fh:
            fh.write('<?php\n$code = $_GET["c"];\neval($code);\n?>\n')
        with open(os.path.join(cls.dir, 'clean.txt'), 'w') as fh:
            fh.write('nothing to see here\n')

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()


class TestBasic(CorpusMixin, unittest.TestCase):
    def test_match_exit_code(self):
        r = run(['-B', '-z', '-d', 'php'], ['evil.php'], cwd=self.dir)
        self.assertEqual(r.returncode, 0)

    def test_no_match_exit_code(self):
        r = run(['-B', '-z', '-d', 'php'], ['clean.txt'], cwd=self.dir)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(r.stdout, '')

    def test_missing_file_exit_code(self):
        r = run(['-B', '-z', '-d', 'php'], ['nosuchfile'], cwd=self.dir)
        self.assertEqual(r.returncode, 2)
        self.assertIn('No such file or directory', r.stderr)

    def test_no_args_shows_usage(self):
        r = run([], cwd=self.dir)
        self.assertEqual(r.returncode, 2)
        self.assertIn('Usage: graudit', r.stdout)

    def test_illegal_option(self):
        r = run(['-9'], cwd=self.dir)
        self.assertEqual(r.returncode, 2)
        self.assertIn('illegal option', r.stderr)
        self.assertIn('Usage: graudit', r.stdout)

    def test_version(self):
        r = run(['-v'])
        self.assertEqual(r.returncode, 0)
        self.assertRegex(r.stdout, r'^graudit version: \d+\.\d+\n$')

    def test_help(self):
        r = run(['-h'])
        self.assertEqual(r.returncode, 1)
        self.assertIn('Usage: graudit', r.stdout)
        self.assertIn('grep rough audit', r.stdout)  # banner shown

    def test_banner_suppressed(self):
        r = run(['-B', '-z', '-d', 'php'], ['evil.php'], cwd=self.dir)
        self.assertNotIn('grep rough audit', r.stdout)

    def test_banner_shown(self):
        r = run(['-z', '-d', 'php'], ['evil.php'], cwd=self.dir)
        self.assertTrue(r.stdout.startswith('=' * 59))

    def test_bad_database(self):
        r = run(['-B', '-z', '-d', 'nosuchdb'], ['evil.php'], cwd=self.dir)
        self.assertEqual(r.returncode, 2)
        self.assertIn('database path not found', r.stderr)


class TestOutputFormat(CorpusMixin, unittest.TestCase):
    def test_plain_match_format(self):
        r = run(['-B', '-z', '-c', '0', '-d', 'php'], ['evil.php'],
                cwd=self.dir)
        lines = r.stdout.splitlines()
        self.assertIn('evil.php:2:$code = $_GET["c"];', lines)
        self.assertIn('evil.php:3:eval($code);', lines)

    def test_context_lines(self):
        with open(os.path.join(self.dir, 'xss.php'), 'w') as fh:
            fh.write('<?php\necho $_GET["id"];\n?>\n')
        r = run(['-B', '-z', '-c', '1', '-d', 'xss'], ['xss.php'],
                cwd=self.dir)
        # match on line 2, context lines use '-' separators
        self.assertIn('xss.php-1-<?php', r.stdout)
        self.assertIn('xss.php:2:echo $_GET["id"];', r.stdout)
        self.assertIn('xss.php-3-?>', r.stdout)
        os.unlink(os.path.join(self.dir, 'xss.php'))

    def test_group_separator(self):
        path = os.path.join(self.dir, 'gap.php')
        with open(path, 'w') as fh:
            fh.write('exec("a")\n' + '\n'.join('x%d' % i for i in range(20))
                     + '\nexec("b")\n')
        r = run(['-B', '-z', '-d', 'php'], ['gap.php'], cwd=self.dir)
        self.assertIn('\n' + SEPARATOR + '\n', r.stdout)
        os.unlink(path)

    def test_color_output(self):
        r = run(['-B', '-c', '0', '-d', 'php'], ['evil.php'], cwd=self.dir)
        # filename in magenta, match in bold red, grep-style erase-in-line
        self.assertIn(ESC + '35m' + ESC + 'Kevil.php', r.stdout)
        self.assertIn(ESC + '01;31m' + ESC + 'K', r.stdout)

    def test_no_color_with_z(self):
        r = run(['-B', '-z', '-d', 'php'], ['evil.php'], cwd=self.dir)
        self.assertNotIn(ESC, r.stdout)

    def test_colour_blind_template(self):
        r = run(['-B', '-b', '-c', '0', '-d', 'php'], ['evil.php'],
                cwd=self.dir)
        self.assertIn(ESC + '93m' + ESC + 'K', r.stdout)

    def test_high_contrast_template(self):
        r = run(['-B', '-Z', '-c', '0', '-d', 'php'], ['evil.php'],
                cwd=self.dir)
        self.assertIn(ESC + '41;01;37m' + ESC + 'K', r.stdout)

    def test_vim_friendly_lines(self):
        r = run(['-B', '-z', '-L', '-c', '0', '-d', 'php'], ['evil.php'],
                cwd=self.dir)
        self.assertIn('evil.php +3:eval($code);', r.stdout)

    def test_case_insensitive(self):
        path = os.path.join(self.dir, 'upper.php')
        with open(path, 'w') as fh:
            fh.write('EVAL($x);\n')
        r = run(['-B', '-z', '-i', '-d', 'php'], ['upper.php'], cwd=self.dir)
        self.assertEqual(r.returncode, 0)
        r = run(['-B', '-z', '-d', 'php'], ['upper.php'], cwd=self.dir)
        self.assertEqual(r.returncode, 1)
        os.unlink(path)

    def test_crlf_removed(self):
        path = os.path.join(self.dir, 'crlf.php')
        with open(path, 'wb') as fh:
            fh.write(b'eval("x");\r\n')
        r = run(['-B', '-z', '-d', 'php'], ['crlf.php'], cwd=self.dir)
        self.assertNotIn('\r', r.stdout)
        os.unlink(path)


class TestFileSelection(CorpusMixin, unittest.TestCase):
    def test_exclude_option(self):
        r = run(['-B', '-z', '-x', '*.php', '-d', 'php'], ['.'],
                cwd=self.dir)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn('evil.php', r.stdout)

    def test_exclude_applies_to_explicit_files(self):
        # grep applies --exclude even to explicitly named files
        r = run(['-B', '-z', '-x', '*.php', '-d', 'php'], ['evil.php'],
                cwd=self.dir)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(r.stdout, '')

    def test_negative_context_is_an_error(self):
        r = run(['-B', '-z', '-c', '-2', '-d', 'php'], ['evil.php'],
                cwd=self.dir)
        self.assertEqual(r.returncode, 2)
        self.assertIn('invalid context length argument', r.stderr)

    def test_exclude_multiple(self):
        with open(os.path.join(self.dir, 'other.js'), 'w') as fh:
            fh.write('exec("x");\n')
        r = run(['-B', '-z', '-x', '*.php,*.js', '-d', 'php'], ['.'],
                cwd=self.dir)
        self.assertNotIn('evil.php', r.stdout)
        self.assertNotIn('other.js', r.stdout)
        os.unlink(os.path.join(self.dir, 'other.js'))

    def test_default_excludes_skip_images(self):
        with open(os.path.join(self.dir, 'pic.png'), 'w') as fh:
            fh.write('exec("x");\n')
        r = run(['-B', '-z', '-d', 'php'], ['.'], cwd=self.dir)
        self.assertNotIn('pic.png', r.stdout)
        # -A scans even those
        r = run(['-B', '-z', '-A', '-d', 'php'], ['.'], cwd=self.dir)
        self.assertIn('pic.png', r.stdout)
        os.unlink(os.path.join(self.dir, 'pic.png'))

    def test_vcs_dirs_skipped(self):
        gitdir = os.path.join(self.dir, '.git')
        os.makedirs(gitdir)
        with open(os.path.join(gitdir, 'evil.php'), 'w') as fh:
            fh.write('exec("x");\n')
        r = run(['-B', '-z', '-d', 'php'], ['.'], cwd=self.dir)
        self.assertNotIn('.git', r.stdout)

    def test_recursive_directory_scan(self):
        sub = os.path.join(self.dir, 'sub', 'deep')
        os.makedirs(sub)
        with open(os.path.join(sub, 'deep.php'), 'w') as fh:
            fh.write('exec("x");\n')
        r = run(['-B', '-z', '-d', 'php'], ['.'], cwd=self.dir)
        self.assertIn('deep.php', r.stdout)

    def test_multiple_targets(self):
        r = run(['-B', '-z', '-d', 'php'], ['clean.txt', 'evil.php'],
                cwd=self.dir)
        self.assertEqual(r.returncode, 0)
        self.assertIn('evil.php', r.stdout)

    def test_binary_file(self):
        path = os.path.join(self.dir, 'bin.php')
        with open(path, 'wb') as fh:
            fh.write(b'exec("x")\x00binary\n')
        r = run(['-B', '-z', '-d', 'php'], ['bin.php'], cwd=self.dir)
        self.assertEqual(r.returncode, 0)
        self.assertIn('binary file matches', r.stderr)
        self.assertEqual(r.stdout, '')
        os.unlink(path)


class TestDatabases(CorpusMixin, unittest.TestCase):
    def test_database_by_name(self):
        r = run(['-B', '-z', '-d', 'python'], ['clean.txt'], cwd=self.dir)
        self.assertEqual(r.returncode, 1)

    def test_database_by_path(self):
        r = run(['-B', '-z', '-d', os.path.join(SIGS, 'php.db')],
                ['evil.php'], cwd=self.dir)
        self.assertEqual(r.returncode, 0)

    def test_database_from_stdin(self):
        with open(os.path.join(SIGS, 'php.db')) as fh:
            rules = fh.read()
        r = run(['-B', '-z', '-d', '-'], ['evil.php'], cwd=self.dir,
                stdin=rules)
        self.assertEqual(r.returncode, 0)
        self.assertIn('eval($code);', r.stdout)

    def test_grdir_env(self):
        misc = os.path.join(ROOT, 'misc')
        r = run(['-B', '-z', '-d', 'rce'], ['evil.php'], cwd=self.dir,
                env={'GRDIR': misc})
        # resolves rce.db from GRDIR; content match is not required
        self.assertNotIn('database path not found', r.stderr)

    def test_list_databases(self):
        r = run(['-l'])
        self.assertEqual(r.returncode, 0)
        listed = [os.path.basename(line) for line in r.stdout.splitlines()
                  if line.endswith('.db')]
        for db in ('php.db', 'python.db', 'xss.db', 'secrets.db',
                   'default.db'):
            self.assertIn(db, listed)

    def test_grargs_env(self):
        r = run(['-d', 'php'], ['evil.php'], cwd=self.dir,
                env={'GRARGS': '-B -z'})
        self.assertNotIn('grep rough audit', r.stdout)
        self.assertNotIn(ESC, r.stdout)
        self.assertEqual(r.returncode, 0)

    def test_all_shipped_databases_compile(self):
        import glob
        dbs = glob.glob(os.path.join(SIGS, '*.db'))
        self.assertGreater(len(dbs), 20)
        for db in dbs:
            r = run(['-B', '-z', '-d', db], ['clean.txt'], cwd=self.dir)
            self.assertEqual(r.returncode, 1,
                             'db %s failed: %s' % (db, r.stderr[:200]))


if __name__ == '__main__':
    unittest.main(verbosity=2)
