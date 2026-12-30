# SPDX-License-Identifier: MIT
"""Verify the actual desktop example on the IPv4 loopback interface only."""
import re
import socket
import struct
import subprocess
import sys


def exchange(sock, unit, transaction, request, expected):
    request = bytes.fromhex(request)
    expected = bytes.fromhex(expected)
    sock.sendall(struct.pack(">HHHB", transaction, 0, len(request) + 1, unit) + request)
    reply = b""
    total = 7 + len(expected)
    while len(reply) < total:
        part = sock.recv(total - len(reply))
        if not part:
            raise RuntimeError("Unexpected disconnect")
        reply += part
    if reply != struct.pack(">HHHB", transaction, 0, len(expected) + 1, unit) + expected:
        raise RuntimeError(f"Unexpected response {reply.hex()}")


def main(app):
    help_text = subprocess.check_output([app, "--help"], text=True, timeout=3)
    if "--tcp-only" not in help_text or "127.0.0.1, no DCP" not in help_text:
        raise RuntimeError("Missing loopback-only usage")
    for args in (("--bus", "dcp"), ("--port", "0"), ("--port", "65536")):
        result = subprocess.run([app, "--tcp-only", *args], stdout=subprocess.PIPE, timeout=3)
        if result.returncode != 2:
            raise RuntimeError(f"Unexpected result for --tcp-only {args}: {result.returncode}")

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        address = probe.getsockname()

    with subprocess.Popen([app, "--tcp-only", "--port", str(address[1])],
                          stdout=subprocess.PIPE, text=True) as child:
        try:
            config = None
            for line in child.stdout:
                if line.startswith("DCP enabled"):
                    raise RuntimeError("DCP must be off in loopback mode")
                if line.startswith("Modbus TCP"):
                    config = re.fullmatch(
                        rf"Modbus TCP 127\.0\.0\.1:{address[1]}, unit (\d+), "
                        r"(\d+) input / (\d+) holding registers", line.strip())
                if line.strip() == "Modbus listening":
                    break
            else:
                raise RuntimeError("Example exited before accepting clients")
            if not config:
                raise RuntimeError("Missing loopback endpoint or register counts")
            unit, inputs, outputs = map(int, config.groups())
            with socket.create_connection(address, timeout=3) as sock:
                exchange(sock, unit, 1, "03 0000 0001", "83 04")  # no published output yet
                exchange(sock, unit, 2, "06 0000 1234", "06 0000 1234")
                exchange(sock, unit, 3, "03 0000 0001", "03 02 1234")
                if min(inputs, outputs) >= 3:
                    exchange(sock, unit, 4, "10 0001 0002 04 abcd 1357", "10 0001 0002")
                    exchange(sock, unit, 5, "04 0000 0003", "04 06 1234 abcd 1357")
                else:
                    exchange(sock, unit, 4, "10 0000 0001 02 abcd", "10 0000 0001")
                    exchange(sock, unit, 5, "04 0000 0001", "04 02 abcd")
        finally:
            child.terminate()
            child.wait(timeout=3)


if __name__ == "__main__":
    main(sys.argv[1])
