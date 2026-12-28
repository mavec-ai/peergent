#!/usr/bin/env python3
"""Run a command under a PTY and print the bootstrap URL it flushes to stdout.

Usage:
    pty_spawn.py [--log PATH] -- <command> [args...]

Only parsed `Peergent web UI: <url>` lines are written to this script's stdout
(`BOOTSTRAP_URL=<url>`), never the raw terminal transcript. stdin lines are
forwarded to the PTY (used to send `link` + Enter for re-issuance). Portable
across Linux and macOS; uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import codecs
import errno
import fcntl
import os
import pty
import re
import select
import signal
import struct
import sys
import termios
import time

URL_RE = re.compile(r"Peergent web UI:\s*(https?://\S+)")


def parse_args(argv: list[str]) -> tuple[str | None, list[str]]:
    if "--" not in argv:
        raise SystemExit("usage: pty_spawn.py [--log PATH] -- <command> [args...]")
    index = argv.index("--")
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--log")
    known, unknown = parser.parse_known_args(argv[:index])
    if unknown:
        raise SystemExit(f"unknown pty_spawn arguments: {unknown}")
    command = argv[index + 1 :]
    if not command:
        raise SystemExit("missing command after --")
    return known.log, command


def main() -> int:
    log_path, command = parse_args(sys.argv[1:])
    pid, master_fd = pty.fork()
    if pid == 0:
        try:
            os.execvp(command[0], command)
        except Exception as error:  # pragma: no cover - exec failure path
            os.write(2, f"pty_spawn exec failed: {error}\n".encode())
            os._exit(127)

    # Give the child a realistic terminal size so wrapped output is readable.
    try:
        fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
    except OSError:
        pass

    log_file = open(log_path, "w", encoding="utf-8", errors="replace") if log_path else None
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    search_buffer = ""
    last_printed_url: str | None = None
    stdin_open = True
    child_status: int | None = None

    def handle_signal(signum, _frame):
        try:
            os.killpg(pid, signal.SIGINT if signum == signal.SIGINT else signal.SIGTERM)
        except OSError:
            pass

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    try:
        while child_status is None:
            read_fds = [master_fd]
            if stdin_open:
                read_fds.append(sys.stdin.fileno())
            try:
                ready, _, _ = select.select(read_fds, [], [], 0.2)
            except (OSError, ValueError):
                break

            if stdin_open and sys.stdin.fileno() in ready:
                try:
                    data = os.read(sys.stdin.fileno(), 4096)
                except OSError:
                    data = b""
                if data:
                    try:
                        os.write(master_fd, data)
                    except OSError:
                        pass
                else:
                    stdin_open = False

            if master_fd in ready:
                try:
                    chunk = os.read(master_fd, 8192)
                except OSError as error:
                    if error.errno == errno.EIO:
                        chunk = b""
                    else:
                        raise
                if chunk:
                    if log_file is not None:
                        log_file.write(chunk.decode("utf-8", errors="replace"))
                        log_file.flush()
                    search_buffer += decoder.decode(chunk)
                    while True:
                        match = URL_RE.search(search_buffer)
                        if not match:
                            # Keep enough trailing text to match a split line.
                            search_buffer = search_buffer[-256:]
                            break
                        url = match.group(1).rstrip("\r\n")
                        search_buffer = search_buffer[match.end() :]
                        if url != last_printed_url:
                            last_printed_url = url
                            sys.stdout.write(f"BOOTSTRAP_URL={url}\n")
                            sys.stdout.flush()
                else:
                    break

            done_pid, status = os.waitpid(pid, os.WNOHANG)
            if done_pid == pid:
                child_status = status
                # Drain any final bytes still buffered on the master side.
                try:
                    while True:
                        ready, _, _ = select.select([master_fd], [], [], 0.05)
                        if not ready:
                            break
                        chunk = os.read(master_fd, 8192)
                        if not chunk:
                            break
                        if log_file is not None:
                            log_file.write(chunk.decode("utf-8", errors="replace"))
                except OSError:
                    pass
                break
    finally:
        if log_file is not None:
            log_file.close()
        try:
            os.close(master_fd)
        except OSError:
            pass

    if child_status is None:
        # Parent loop ended (e.g. EIO): reap the child, escalating if needed.
        for _ in range(20):
            try:
                done_pid, status = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                done_pid, status = pid, 0
            if done_pid == pid:
                child_status = status
                break
            time.sleep(0.05)
        if child_status is None:
            try:
                os.killpg(pid, signal.SIGTERM)
            except OSError:
                pass
            try:
                _, child_status = os.waitpid(pid, 0)
            except ChildProcessError:
                child_status = 0

    if os.WIFEXITED(child_status):
        return os.WEXITSTATUS(child_status)
    if os.WIFSIGNALED(child_status):
        return 128 + os.WTERMSIG(child_status)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
