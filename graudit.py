#!/usr/bin/env python3
# graudit - Rough code review tool using grep-like pattern matching
# Python port of graudit (https://github.com/wireghoul/graudit)
# Originally written by Wireghoul - http://www.justanotherhacker.com
# Released under the GPL licence

import fnmatch
import getopt
import glob
import os
import re
import shlex
import sys
import warnings
from bisect import bisect_right

VERSION = '4.0'
SEPARATOR = '##############################################'

BANNER = r'''===========================================================
                                      .___ __  __   
          _________________  __ __  __| _/|__|/  |_ 
         / ___\_` __ \__  \ |  |  \/ __ | | \\_  __\
        / /_/  >  | \// __ \|  |  / /_/ | |  ||  |  
        \___  /|__|  (____  /____/\____ | |__||__|  
       /_____/            \/           \/           
              grep rough audit - static analysis tool
                  v4.0 written by @Wireghoul
=================================[justanotherhacker.com]==='''

USAGE = '''Usage: graudit [opts] /path/to/scan

OPTIONS
  -d <dbname> database to use or /path/to/file.db (uses default if not specified)
  -A scan unwanted and difficult (ALL) files
  -x exclude these files (comma separated list: -x *.js,*.sql)
  -i case in-sensitive scan
  -c <num> number of lines of context to display, default is 2

  -B supress banner
  -L vim friendly lines
  -b colour blind friendly template
  -z supress colors
  -Z high contrast colors
  
  -l lists databases available
  -v prints version number
  -h prints this help screen
'''

# Files excluded by default (cleared by -A)
DEFAULT_EXCLUDES = ['*.bz2', '*.gz', '*.zip', '*.rar',
                    '*.gif', '*.jpg', '*.png', '*.map']

# Directories always excluded from recursive scans
EXCLUDE_DIRS = ['.svn', 'CVS', '.git']

# Colour templates, modelled on grep's GREP_COLORS (ms/fn/ln/se)
COLOR_DEFAULT = {'ms': '01;31', 'fn': '35', 'ln': '32', 'se': '36'}
COLOR_BLIND = {'ms': '93', 'fn': '94', 'ln': '92', 'se': '32'}
COLOR_HIGH_CONTRAST = {'ms': '41;01;37', 'fn': '35', 'ln': '32', 'se': '36'}


def banner(hide):
    if not hide:
        print(BANNER)


def usage(hide):
    banner(hide)
    print(USAGE)


def listdb(basedir, hide):
    banner(hide)
    dirs = []
    grdir = os.environ.get('GRDIR')
    if grdir and os.path.isdir(grdir):
        dirs.append(grdir)
    for d in ['/usr/share/graudit',
              os.path.expanduser('~/.graudit'),
              os.path.join(basedir, 'signatures'),
              os.path.join(basedir, 'misc')]:
        if os.path.isdir(d):
            dirs.append(d)
    home_sigs = os.path.expanduser('~/graudit/signatures')
    if os.path.isdir(home_sigs) and not os.path.samefile(
            os.path.abspath(basedir), os.path.expanduser('~/graudit')):
        dirs.append(home_sigs)
    for d in dirs:
        for f in sorted(glob.glob(os.path.join(d, '*.db'))):
            print(f)


def find_database(sigdb, basedir):
    """Resolve a database name to a file path, in order of precedence."""
    if sigdb in ('-', '/dev/stdin'):
        return '-'
    candidates = []
    grdir = os.environ.get('GRDIR')
    if grdir:
        candidates.append(os.path.join(grdir, sigdb + '.db'))
    candidates.append(os.path.join('/usr/share/graudit', sigdb + '.db'))
    candidates.append(os.path.join(os.path.expanduser('~/.graudit'),
                                   sigdb + '.db'))
    candidates.append(os.path.join(basedir, 'signatures', sigdb + '.db'))
    candidates.append(os.path.join(basedir, 'misc', sigdb + '.db'))
    candidates.append(os.path.join(os.path.expanduser('~/graudit/signatures'),
                                   sigdb + '.db'))
    for path in candidates:
        if os.path.isfile(path):
            return path
    # Otherwise treat it as a (possibly full) path
    return sigdb


# POSIX character classes used in ERE patterns, expanded for Python re.
# They are replaced *inside* bracket expressions, e.g. [[:alnum:]_] -> [A-Za-z0-9_]
# Note: whitespace/control entries use literal characters, not escapes,
# because backslashes inside bracket expressions are literal in ERE and
# get escaped (doubled) by _sanitize_ere afterwards.
# Newline is deliberately excluded from 'space' and 'cntrl': grep matches
# line by line, so a pattern can never see '\n'. This keeps it safe to run
# the combined regex over a whole file's text in one pass.
POSIX_CLASSES = {
    'alnum': 'A-Za-z0-9',
    'alpha': 'A-Za-z',
    'blank': ' \t',
    'cntrl': '\x00-\x09\x0b-\x1f\x7f',
    'digit': '0-9',
    'graph': '!-~',
    'lower': 'a-z',
    'print': ' -~',
    'punct': '!-/:-@[-`{-~',
    'space': ' \t\v\f\r',
    'upper': 'A-Z',
    'xdigit': '0-9A-Fa-f',
}

_POSIX_CLASS_RE = re.compile(
    r'\[:(alnum|alpha|blank|cntrl|digit|graph|lower|print|punct|space|upper|xdigit):\]')


def ere_to_python(pattern):
    """Translate the GNU ERE constructs that differ from Python re."""
    pattern = pattern.replace(r'\<', r'\b').replace(r'\>', r'\b')
    pattern = _POSIX_CLASS_RE.sub(
        lambda m: POSIX_CLASSES[m.group(1)], pattern)
    return _sanitize_ere(pattern)


def _sanitize_ere(pattern):
    """Fix up ERE syntax that Python re interprets differently:
    - a ')' without a matching '(' is a literal in GNU grep, an error in
      Python re, so escape it;
    - backslashes inside bracket expressions are literal characters in
      ERE but escapes in Python re, so double them."""
    out = []
    depth = 0
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if in_class:
            if ch == ']':
                in_class = False
                out.append(ch)
            elif ch == '\\':
                out.append('\\\\')
            else:
                out.append(ch)
        elif ch == '\\' and i + 1 < n:
            pair = pattern[i:i + 2]
            if pair == r'\s':
                # GNU grep's \s matches newline too, but grep matches line
                # by line so it can never see one; exclude it so the
                # combined regex stays line-safe over whole-file text
                out.append(r'[^\S\n]')
            else:
                out.append(pair)
            i += 2
            continue
        elif ch == '[':
            in_class = True
            out.append(ch)
        elif ch == '(':
            depth += 1
            out.append(ch)
        elif ch == ')':
            if depth > 0:
                depth -= 1
                out.append(ch)
            else:
                out.append(r'\)')
        else:
            out.append(ch)
        i += 1
    return ''.join(out)


def load_patterns(dbpath):
    if dbpath == '-':
        text = sys.stdin.read()
    else:
        with open(dbpath, 'r', errors='replace') as fh:
            text = fh.read()
    return [line for line in text.splitlines()]


def compile_patterns(patterns, ignorecase, prog):
    """Returns (combined, individuals): a single regex matching any pattern
    (used to test lines), and the individually compiled patterns (used to
    reproduce grep's leftmost-longest match highlighting)."""
    flags = re.MULTILINE  # ^/$ match at line boundaries in whole-file text
    if ignorecase:
        flags |= re.IGNORECASE
    translated = []
    individuals = []
    with warnings.catch_warnings():
        # Translated POSIX classes can still trip Python's future-proofing
        warnings.simplefilter('ignore', FutureWarning)
        for pat in patterns:
            p = ere_to_python(pat)
            try:
                compiled = re.compile('(?:%s)' % p, flags)
            except re.error as exc:
                sys.stderr.write('%s: %s (in pattern %r)\n' % (prog, exc, pat))
                sys.exit(2)
            translated.append('(?:%s)' % p)
            individuals.append(compiled)
        if not translated:
            # An empty database matches nothing
            return re.compile(r'(?!)', flags), individuals
        return re.compile('|'.join(translated), flags), individuals


class Renderer:
    """Renders grep-style output lines, with optional colour."""

    def __init__(self, color_mode, colors, vimlines):
        self.color_mode = color_mode
        self.colors = colors
        self.vimlines = vimlines

    def _sgr(self, code):
        return '\x1b[%sm\x1b[K' % code

    @property
    def _reset(self):
        return self._sgr('')

    def separator(self):
        if self.color_mode:
            return self._sgr(self.colors['se']) + SEPARATOR + self._reset
        return SEPARATOR

    def line(self, filename, lineno, text, is_match, rx=None, matchers=()):
        if self.vimlines:
            sep1 = ' +'
        else:
            sep1 = ':' if is_match else '-'
        sep2 = ':' if is_match else '-'
        if self.color_mode:
            out = (self._sgr(self.colors['fn']) + filename + self._reset +
                   self._sgr(self.colors['se']) + sep1 + self._reset +
                   self._sgr(self.colors['ln']) + str(lineno) + self._reset +
                   self._sgr(self.colors['se']) + sep2 + self._reset)
            if is_match and rx is not None:
                out += self._highlight(text, rx, matchers)
            else:
                out += text
            return out
        return '%s%s%d%s%s' % (filename, sep1, lineno, sep2, text)

    def _highlight(self, text, rx, matchers):
        """Wrap matches in the match colour. GNU grep uses leftmost-longest
        (POSIX) semantics over the whole pattern set; Python re alternation
        is leftmost-first, so at each match position the longest match of
        any individual pattern is taken instead."""
        ms_start = self._sgr(self.colors['ms'])
        out = []
        last = 0
        pos = 0
        while True:
            m = rx.search(text, pos)
            if m is None:
                break
            start = m.start()
            best = m.end()
            for p in matchers:
                pm = p.match(text, start)
                if pm is not None and pm.end() > best:
                    best = pm.end()
            if best == start:
                # zero-width match: advance, but note that re.search with
                # pos > len(text) still matches empty at the end
                if start >= len(text):
                    break
                pos = start + 1
                continue
            out.append(text[last:start])
            out.append(ms_start)
            out.append(text[start:best])
            out.append(self._reset)
            last = best
            pos = best
        out.append(text[last:])
        return ''.join(out)


def excluded(name, patterns):
    base = os.path.basename(name)
    return any(fnmatch.fnmatch(base, pat) for pat in patterns)


def iter_targets(targets, excludefiles, prog):
    """Yield (path, display_name) for each scannable regular file."""
    for target in targets:
        if os.path.isdir(target):
            for root, dirs, files in os.walk(target):
                dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
                for name in files:
                    if excluded(name, excludefiles):
                        continue
                    path = os.path.join(root, name)
                    if os.path.isfile(path):
                        yield path, path
        elif os.path.exists(target):
            # grep applies --exclude even to explicitly named files
            if not excluded(target, excludefiles):
                yield target, target
        else:
            sys.stderr.write('%s: %s: No such file or directory\n'
                             % (prog, target))


def scan_file(path, display, rx, matchers, context, renderer, prog):
    """Scan one file. Returns (matched, had_error)."""
    try:
        with open(path, 'rb') as fh:
            data = fh.read()
    except OSError as exc:
        sys.stderr.write('%s: %s: %s\n' % (prog, display, exc.strerror))
        return False, True

    if b'\x00' in data:
        # Binary file: mimic grep's report
        text = data.decode('utf-8', errors='replace')
        if rx.search(text):
            sys.stderr.write('%s: %s: binary file matches\n' % (prog, display))
            return True, False
        return False, False

    text = data.decode('utf-8', errors='replace').replace('\r', '')
    lines = text.split('\n')
    if lines and lines[-1] == '':
        lines.pop()

    # Run the combined regex over the whole text in a single pass and map
    # match positions back to line numbers; this is much faster than a
    # per-line search loop. Patterns are guaranteed not to match across
    # newlines (see ere_to_python), so every match falls on one line.
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line) + 1)
    match_idx = set()
    for m in rx.finditer(text):
        i = bisect_right(offsets, m.start()) - 1
        match_idx.add(min(i, len(lines) - 1))
    if not match_idx:
        return False, False
    match_idx = sorted(match_idx)

    n = len(lines)
    intervals = []
    for i in match_idx:
        start = max(0, i - context)
        end = min(n - 1, i + context)
        if intervals and start <= intervals[-1][1] + 1:
            intervals[-1][1] = max(intervals[-1][1], end)
        else:
            intervals.append([start, end])

    out = []
    match_set = set(match_idx)
    for start, end in intervals:
        # GNU grep prints the group separator between any two output
        # groups, even when they belong to different files
        if scan_file.groups_printed > 0:
            out.append(renderer.separator())
        scan_file.groups_printed += 1
        for i in range(start, end + 1):
            is_match = i in match_set
            out.append(renderer.line(display, i + 1, lines[i], is_match,
                                     rx if is_match else None, matchers))
    sys.stdout.write('\n'.join(out) + '\n')
    return True, False


scan_file.groups_printed = 0


def main(argv):
    prog = argv[0] if argv else 'graudit'
    basedir = os.path.dirname(os.path.realpath(__file__))

    # GRARGS supplies default options, prepended to the command line
    grargs = os.environ.get('GRARGS', '')
    args = shlex.split(grargs) + argv[1:]

    try:
        opts, targets = getopt.getopt(args, 'AbBhvilLzZd:c:x:')
    except getopt.GetoptError as exc:
        if exc.opt:
            sys.stderr.write('%s: illegal option -- %s\n' % (prog, exc.opt))
        else:
            sys.stderr.write('%s: %s\n' % (prog, exc.msg))
        usage(False)
        return 2

    hidebanner = False
    context = 1
    sigdb = 'default'
    icase = False
    vimlines = False
    color_mode = True
    colors = COLOR_DEFAULT
    excludefiles = list(DEFAULT_EXCLUDES)
    extra_excludes = []

    for opt, val in opts:
        if opt == '-B':
            hidebanner = True
        elif opt == '-h':
            usage(hidebanner)
            return 1
        elif opt == '-v':
            print('graudit version: %s' % VERSION)
            return 0
        elif opt == '-l':
            listdb(basedir, hidebanner)
            return 0
        elif opt == '-b':
            colors = COLOR_BLIND
        elif opt == '-z':
            color_mode = False
        elif opt == '-Z':
            colors = COLOR_HIGH_CONTRAST
        elif opt == '-c':
            try:
                context = int(val)
                if context < 0:
                    raise ValueError
            except ValueError:
                sys.stderr.write('%s: %s: invalid context length argument\n'
                                 % (prog, val))
                return 2
        elif opt == '-d':
            sigdb = val
        elif opt == '-i':
            icase = True
        elif opt == '-x':
            extra_excludes.extend(val.split(','))
        elif opt == '-L':
            vimlines = True
        elif opt == '-A':
            excludefiles = []

    excludefiles.extend(extra_excludes)

    database = find_database(sigdb, basedir)

    if not targets:
        usage(hidebanner)
        return 2

    if database != '-' and not os.path.exists(database):
        banner(hidebanner)
        print()
        sys.stderr.write('database path not found for db: "%s", '
                         'try running graudit -h\n' % database)
        return 2

    banner(hidebanner)

    try:
        patterns = load_patterns(database)
    except OSError as exc:
        sys.stderr.write('%s: %s: %s\n' % (prog, database, exc.strerror))
        return 2
    rx, matchers = compile_patterns(patterns, icase, prog)

    renderer = Renderer(color_mode, colors, vimlines)
    matched_any = False
    had_error = False
    for path, display in iter_targets(targets, excludefiles, prog):
        matched, err = scan_file(path, display, rx, matchers, context,
                                 renderer, prog)
        matched_any = matched_any or matched
        had_error = had_error or err

    # A missing target means exit code 2, even if other files matched
    for target in targets:
        if not os.path.exists(target):
            had_error = True

    if had_error:
        return 2
    return 0 if matched_any else 1


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv))
    except BrokenPipeError:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        sys.exit(0)
    except KeyboardInterrupt:
        sys.exit(130)
