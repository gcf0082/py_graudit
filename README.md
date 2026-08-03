py_graudit
===============================================================================

py_graudit is a Python port of [graudit](https://github.com/wireghoul/graudit),
the rough code review tool by Wireghoul. It finds potential security flaws in
source code using extended regular expression signature databases, and is a
drop-in replacement for the original shell script: same options, same output
format (including grep-style colours), same exit codes, same databases.

Only Python 3 (standard library) is required — no grep, no dependencies.

Installation
===============================================================================

No build step is needed. Clone or copy this directory anywhere and run the
script directly:

```
git clone <this-repo> py_graudit
cd py_graudit
./graudit.py -h
```

To use it like a regular command, put a symlink on your `PATH`:

```
sudo ln -s "$PWD/graudit.py" /usr/local/bin/graudit
# or, per-user:
mkdir -p ~/bin && ln -s "$PWD/graudit.py" ~/bin/graudit
```

If you keep your own rule sets elsewhere, point `GRDIR` at that directory:

```
echo 'export GRDIR=/path/to/your/signatures' >> ~/.bashrc
```

Usage
===============================================================================

```
./graudit.py [opts] /path/to/scan

OPTIONS
  -d <dbname> database to use or /path/to/file.db (uses default if not specified)
  -A scan unwanted and difficult (ALL) files
  -x exclude these files (comma separated list: -x *.js,*.sql)
  -i case in-sensitive scan
  -c <num> number of lines of context to display before and after a match

  -B suppress banner
  -L vim friendly lines
  -b colour blind friendly template
  -z suppress colors
  -Z high contrast colors

  -l lists databases available
  -v prints version number
  -h prints this help screen
```

Exit codes follow grep: `0` when matches were found, `1` when none, `2` on
error (missing file, bad option, ...).

You can set default command line options via the `GRARGS` environment
variable:

```
echo 'GRARGS="-b -L"; export GRARGS' >> ~/.bashrc
```

For convenience you may want to put a `graudit` symlink or alias pointing at
`graudit.py` somewhere on your `PATH`.

Examples
===============================================================================

Scan a directory with the default database:

```
graudit.py /path/to/source
```

Scan PHP code with the PHP signatures, showing 3 lines of context and no
colours (handy for reports and log files):

```
graudit.py -B -z -d php -c 3 /var/www/html > report.txt
```

Scroll through coloured output interactively:

```
graudit.py -d secrets . | less -R
```

Jump straight to the first finding in vim (`-L` prints `file +line`):

```
vim $(graudit.py -B -z -L -c 0 -d php . | awk -F'[ :]' '{print $2, $1}' | head -1)
```

Exclude generated files from the scan:

```
graudit.py -x '*.min.js,*.sql' -d js .
```

Use your own rules — from a file or straight from stdin:

```
graudit.py -d /path/to/my-rules.db .
printf 'os\\.system' | graudit.py -d - .
```

A rule file contains one POSIX extended regular expression per line, e.g.:

```
dangerous_function[[:space:]]*\(
```

Scripting: the exit code tells you whether anything was found, so audits fit
naturally into CI jobs and pre-commit hooks:

```
if graudit.py -B -z -d php src/ > findings.txt; then
    echo "potential security issues found, see findings.txt" >&2
    exit 1
fi
```

Databases
===============================================================================

The signature databases in `signatures/` (and `misc/`) are the original
graudit ones, used unmodified. Databases are resolved in this order of
precedence:

  1. Custom location specified via the GRDIR environment variable
  2. /usr/share/graudit/
  3. $HOME/.graudit/
  4. The signatures/ directory relative to graudit.py
  5. The misc/ directory relative to graudit.py
  6. $HOME/graudit/signatures/
  7. Any file specified with a full path, i.e: /home/user/my.db
  8. Rules can be read from stdin by supplying - or /dev/stdin as the database

`graudit.py -l` lists the database files found in these locations.

Included databases: actionscript, android, asp, c, cobol, default (used when
-d is omitted), docker, dotnet, eiffel, exec, fruit, go, ios, java, js, jwt,
kotlin, nim, perl, php, python, ruby, scala, secrets, secrets-b64, spsqli,
sql, strings, typescript, xss — plus the auxiliary ones in misc/.

You can extend the existing databases or write your own; each line of a .db
file is one POSIX extended regular expression.

Implementation notes
===============================================================================

* ERE patterns are translated to Python `re` at load time: POSIX character
  classes (`[[:digit:]]` etc.) are expanded, `\<`/`\>` become `\b`, literal
  backslashes inside bracket expressions are handled, and unmatched `)` is
  treated as a literal, like GNU grep does.
* Match highlighting follows POSIX leftmost-longest semantics, matching GNU
  grep's output byte for byte.
* The pure-Python regex engine is roughly 5-6x slower than GNU grep's DFA on
  very large trees; for typical repositories the difference is negligible.

Tests
===============================================================================

```
python3 tests/test_graudit.py
```

The port was verified against the original graudit: on the upstream test
corpus, all 29 databases x 8 option combinations produce byte-identical
output and identical exit codes, and the upstream shell test suite passes.

Credits
===============================================================================

  * Wireghoul - http://www.justanotherhacker.com (original graudit)
  * Signature databases and license (GPL) from the upstream project
