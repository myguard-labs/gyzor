#!/usr/bin/env python3
"""The real Pyzor client and server, as the reference for the protocol tests.

Needs pyzor 1.1.2 (pip install --no-deps pyzor==1.1.2):

    pyzor_ref.py record                    write wire.json next to this file
    pyzor_ref.py serve                     run pyzord until stdin closes; prints its port
    pyzor_ref.py report HOST PORT FILE     report one message with the real client
"""
import contextlib
import email
import json
import logging
import os
import sys
import tempfile
import threading
import time

import pyzor.account
import pyzor.client
import pyzor.digest
import pyzor.message
import pyzor.server

HERE = os.path.dirname(os.path.abspath(__file__))
USER, KEY = "bob", "8c1f0e2b9d3a4756e0b1c2d3e4f5a6b7c8d9e0f1"
DIGEST = "49d1baf2f1e1e8bbd8ee8a4ea8c1fd2f1ea1d2c3"


@contextlib.contextmanager
def pyzord():
    """The server with its database in memory: anonymous may do what the default
    allows, and USER may do everything."""
    with tempfile.TemporaryDirectory() as home:
        passwd, access = os.path.join(home, "passwd"), os.path.join(home, "access")
        with open(passwd, "w") as fh:
            fh.write("%s : %s\n" % (USER, KEY))
        with open(access, "w") as fh:
            fh.write("check report ping pong info : anonymous : allow\n")
            fh.write("all : %s : allow\n" % USER)
        server = pyzor.server.Server(("127.0.0.1", 0), {}, passwd, access)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()
            server.server_close()


class Recorder(pyzor.client.Client):
    """The client, keeping the last request and answer as they were on the wire."""

    def send(self, msg, address):
        sock = pyzor.client.Client.send(self, msg, address)
        self.request = msg.as_string()
        return sock

    def read_response(self, sock, expected_id):
        self.answer = sock.recv(self.max_packet_size, 2).decode()  # 2: MSG_PEEK
        return pyzor.client.Client.read_response(self, sock, expected_id)


def record():
    now, threads = 1700000000, iter(range(4242, 5000))
    time.time = lambda: now
    pyzor.message.ThreadId.generate = classmethod(lambda cls: cls(next(threads)))
    steps = [
        # name, operation, user, key
        ("ping", "ping", None, None),
        ("ping with an account", "ping", USER, KEY),
        ("check of an unknown digest", "check", None, None),
        ("report", "report", None, None),
        ("report with an account", "report", USER, KEY),
        ("check after two reports", "check", None, None),
        ("whitelist without permission", "whitelist", None, None),
        ("whitelist", "whitelist", USER, KEY),
        ("check with an account", "check", USER, KEY),
        ("key in capitals", "check", USER, KEY.upper()),
        ("wrong key", "report", USER, "00" + KEY[2:]),
        ("unknown user", "check", "eve", KEY),
    ]
    rows = []
    with pyzord() as address:
        for name, op, user, key in steps:
            accounts = {}
            if user:
                accounts[address] = pyzor.account.Account(user, "salt", key)
            client = Recorder(accounts, timeout=5)
            args = () if op == "ping" else (DIGEST,)
            got = getattr(client, op)(*args, address=address)
            rows.append({
                "name": name, "op": op, "digest": args[0] if args else "",
                "user": user or "", "key": key or "", "time": now,
                "thread": int(email.message_from_string(client.request)["Thread"]),
                "request": client.request, "answer": client.answer,
                "code": got.get_code(), "diag": got.get_diag(),
                "count": int(got["Count"] or 0), "wl_count": int(got["WL-Count"] or 0),
            })
    with open(os.path.join(HERE, "wire.json"), "w") as fh:
        json.dump(rows, fh, indent=1)
        fh.write("\n")
    print("recorded %d exchanges" % len(rows))


def serve():
    with pyzord() as address:
        print(address[1], flush=True)
        sys.stdin.read()


def report(host, port, path):
    with open(path, "rb") as fh:
        digest = pyzor.digest.DataDigester(email.message_from_bytes(fh.read())).value
    got = pyzor.client.Client(timeout=5).report(digest, (host, int(port)))
    sys.exit(0 if got.is_ok() else str(got))


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    {"record": record, "serve": serve, "report": report}[sys.argv[1]](*sys.argv[2:])
