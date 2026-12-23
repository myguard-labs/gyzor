#!/usr/bin/env python3
"""Write expected.tsv: the digests of the test mails according to the REAL pyzor.

It is the source of truth for the parity test. Run it with pyzor 1.1.2 on CPython
3.14.11 (pip install --no-deps pyzor==1.1.2); CI does so and fails when the committed
file differs. Python itself reads some mails differently in other versions.

The mails are corpus/*.eml and the lines of mails.txt: a name, a tab, and the mail
with \\n, \\r, \\t and \\xNN escapes.
"""
import email
import glob
import os

from pyzor.digest import DataDigester

here = os.path.dirname(os.path.abspath(__file__))

mails = []
for path in sorted(glob.glob(os.path.join(here, "corpus", "*.eml"))):
    with open(path, "rb") as fh:
        mails.append((os.path.basename(path), fh.read()))
with open(os.path.join(here, "mails.txt"), encoding="ascii") as fh:
    for line in fh:
        name, text = line.rstrip("\n").split("\t")
        mails.append((name, text.encode("ascii").decode("unicode_escape").encode("latin-1")))

out = os.path.join(here, "expected.tsv")
with open(out, "w", encoding="ascii") as fh:
    for name, raw in mails:
        fh.write("%s\t%s\n" % (name, DataDigester(email.message_from_bytes(raw)).value))

print("wrote %d digests to %s" % (len(mails), out))
