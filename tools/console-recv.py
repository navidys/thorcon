#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Navid Yaghoobi
# SPDX-License-Identifier: MIT

"""Minimal Thorcon detached-console recorder (Linux).

Run before thorcon create, in a trusted private directory:
    python3 console-recv.py /run/thorcon-demo/console.sock \
        /run/thorcon-demo/console.log
This is a one-container test helper, not a full attach/resize manager.
"""
import argparse
import array
import errno
import os
import socket
import stat

def receive_and_record(connection, log_path):
    master = None
    try:
        with connection:
            rights = array.array("i")
            data, ancillary, flags, _ = connection.recvmsg(
                256, socket.CMSG_SPACE(rights.itemsize), socket.MSG_CMSG_CLOEXEC
            )
            for level, kind, payload in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    rights.frombytes(payload[:len(payload) - len(payload) % rights.itemsize])
            if (not data or data != b"T" or len(rights) != 1 or
                    flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC)):
                for fd in rights:
                    os.close(fd)
                raise RuntimeError("invalid Thorcon console handoff")
            master = rights[0]
            if not os.isatty(master):
                raise RuntimeError("received descriptor is not a PTY")
        # The sender has finished setting up its slave. Keep this
        # master open while reading; closing it may hang up the job.
        with open(log_path, "xb", buffering=0) as log:
            while True:
                try:
                    chunk = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break  # Linux PTY: all slave FDs closed.
                    raise
                if not chunk:
                    break
                view = memoryview(chunk)
                while view:
                    written = log.write(view)
                    if written is None or written <= 0:
                        raise OSError("console log write failed")
                    view = view[written:]
    finally:
        if master is not None:
            os.close(master)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("socket", help="absolute host socket pathname")
    parser.add_argument("log", help="file for terminal output (must not exist)")
    args = parser.parse_args()
    if not os.path.isabs(args.socket):
        parser.error("socket must be absolute")
    parent = os.stat(os.path.dirname(args.socket))
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        parser.error("socket parent must be owned by this user and private (0700)")
    os.umask(0o077)

    # Never unlink or overwrite an existing socket or output file.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(args.socket)
        identity = os.lstat(args.socket)
        try:
            server.listen(1)
            print(f"waiting at {args.socket}", flush=True)
            connection, _ = server.accept()
            receive_and_record(connection, args.log)
        finally:
            # Remove only the socket this invocation created.
            try:
                current = os.lstat(args.socket)
                if (stat.S_ISSOCK(current.st_mode) and
                        (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino)):
                    os.unlink(args.socket)
            except FileNotFoundError:
                pass

if __name__ == "__main__":
    main()
