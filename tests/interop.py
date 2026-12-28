#!/usr/bin/env python3
"""Check Muhur against the reference implementation of age, in both directions.

Usage: interop.py path/to/muhur
Needs `age` 1.3 or newer and `tar` on PATH. Runs on Linux and macOS.
"""

import filecmp
import os
import pty
import re
import select
import subprocess
import sys
import tempfile
import time

MUHUR = os.path.abspath(sys.argv[1])
PASSPHRASE = "çok gizli parola 42"


def run(*args, ok=True, **kwargs):
    result = subprocess.run(args, capture_output=True, **kwargs)
    if ok != (result.returncode == 0):
        sys.exit(f"{args} returned {result.returncode}:\n{result.stderr.decode()}")
    return result


def typed(args, answers, ok=True):
    """Run a program on a terminal and answer each passphrase prompt."""
    pid, terminal = pty.fork()
    if pid == 0:
        os.execvp(args[0], args)
    seen, pending, deadline = b"", list(answers), time.time() + 60
    while time.time() < deadline:
        if not select.select([terminal], [], [], 0.5)[0]:
            continue
        try:
            data = os.read(terminal, 4096)
        except OSError:
            break
        if not data:
            break
        seen += data
        if pending and re.search(rb"(passphrase|Passphrase|Repeat it)[^\n]*: ?(\x1b\S*)?$", seen):
            time.sleep(0.2)
            os.write(terminal, pending.pop(0))
            seen += b"\n"
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    if ok != (status == 0) or pending:
        sys.exit(f"{args} returned {status}, {len(pending)} answers unused:\n{seen.decode()}")
    return seen.decode()


def check(name):
    print(f"ok  {name}", flush=True)


with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    line = PASSPHRASE.encode() + b"\n"
    with open("pass", "wb") as f:
        f.write(line)
    with open("data.bin", "wb") as f:
        f.write(os.urandom(300_000))
    os.makedirs("klasör/alt/boş")
    with open("klasör/alt/ığüşöç.txt", "w", encoding="utf-8") as f:
        f.write("merhaba")

    def same(other):
        if not filecmp.cmp("data.bin", other, shallow=False):
            sys.exit(f"{other} differs from the original")

    for flags in ([], ["--armor"]):
        kind = "text" if flags else "binary"
        run(MUHUR, "encrypt", "data.bin", "-f", "--passphrase-file", "pass", *flags)
        typed(["age", "-d", "-o", "a.out", "data.bin.age"], [line])
        same("a.out")
        check(f"age opens a passphrase file from muhur ({kind})")

        typed(["age", "-p", "-o", "b.age", *flags, "data.bin"], [line, line])
        run(MUHUR, "decrypt", "b.age", "-f", "-o", "b.out", "--passphrase-file", "pass")
        same("b.out")
        check(f"muhur opens a passphrase file from age ({kind})")

    run(MUHUR, "keygen", "-o", "key.age", "--passphrase-file", "pass")
    public = run(MUHUR, "public", "-i", "key.age").stdout.decode().strip()
    run("age", "-r", public, "-o", "c.age", "data.bin")
    run(MUHUR, "decrypt", "c.age", "-i", "key.age", "-o", "c.out", "--passphrase-file", "pass")
    same("c.out")
    check("muhur opens a post-quantum file from age")

    run(MUHUR, "encrypt", "data.bin", "-r", public, "-o", "d.age")
    typed(["age", "-d", "-i", "key.age", "-o", "d.out", "d.age"], [line])
    same("d.out")
    check("age opens a post-quantum file from muhur, using muhur's own key file")

    run("age-keygen", "-o", "classic.txt")
    classic = run("age-keygen", "-y", "classic.txt").stdout.decode().strip()
    run(MUHUR, "encrypt", "data.bin", "-r", classic, "-o", "e.age")
    run("age", "-d", "-i", "classic.txt", "-o", "e.out", "e.age")
    same("e.out")
    run("age", "-r", classic, "-o", "f.age", "data.bin")
    run(MUHUR, "decrypt", "f.age", "-i", "classic.txt", "-o", "f.out")
    same("f.out")
    check("classic X25519 keys, both directions")

    mixed = run(MUHUR, "encrypt", "data.bin", "-r", public, "-r", classic, "-o", "x.age", ok=False)
    assert b"cannot be combined" in mixed.stderr and not os.path.exists("x.age")
    check("mixing post-quantum and classic keys is refused")

    run(MUHUR, "encrypt", "klasör", "-r", classic)
    run("age", "-d", "-i", "classic.txt", "-o", "folder.tar", "klasör.tar.age")
    os.mkdir("untar")
    run("tar", "xf", "folder.tar", "-C", "untar")
    run("diff", "-r", "klasör", "untar/klasör")
    check("a folder from muhur unpacks with age and tar")

    typed([MUHUR, "encrypt", "data.bin", "-o", "g.age"], [line, line])
    typed([MUHUR, "decrypt", "g.age", "-o", "g.out"], [line])
    same("g.out")
    typed([MUHUR, "decrypt", "g.age", "-o", "h.out"], [b"wrong\n"], ok=False)
    assert not os.path.exists("h.out")
    typed([MUHUR, "encrypt", "data.bin", "-o", "i.age"], [line, b"typo\n"], ok=False)
    typed([MUHUR, "encrypt", "data.bin", "-o", "i.age"], [b"\x03"], ok=False)
    assert not os.path.exists("i.age")
    check("typing passphrases: right, wrong, mistyped, Ctrl+C")

    left = [name for name in os.listdir() if name.startswith(".muhur-")]
    assert not left, left
    check("no temporary files left behind")
