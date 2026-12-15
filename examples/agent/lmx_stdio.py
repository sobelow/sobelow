"""Give Lemieux one ready Sobelow stdio session, even after a slow scan."""

import json
import os
import select
import subprocess
import sys
from contextlib import ExitStack, contextmanager
from pathlib import Path


def endpoint(path, access, mode):
    # Do not block opening a pipe if the other process has already exited.
    fd = os.open(path, access | os.O_NONBLOCK)
    os.set_blocking(fd, True)
    return open(fd, mode, buffering=0)


def pipe(stack, path):
    os.mkfifo(path, 0o600)
    reader = stack.enter_context(endpoint(path, os.O_RDONLY, "rb"))
    writer = stack.enter_context(endpoint(path, os.O_WRONLY, "wb"))
    return reader, writer


@contextmanager
def prepared(server, directory):
    # The first turn has its own grace period, independent of startup_timeout.
    # Start the advisory server before launching the client. A successful ping
    # proves the initial scan completed and leaves the handshake to Lemieux.
    requests, replies = directory / "requests", directory / "replies"
    with ExitStack() as stack:
        incoming, writer = pipe(stack, requests)
        reader, outgoing = pipe(stack, replies)
        process = subprocess.Popen([server["command"], *server["args"]],
                                   stdin=incoming, stdout=outgoing)
        incoming.close()
        outgoing.close()
        try:
            writer.write(b'{"jsonrpc":"2.0","id":0,"method":"ping"}' + b"\n")
            ready, _, _ = select.select([reader], [], [], server["startup_timeout"] / 1000)
            reply = reader.readline() if ready else b""
            if not reply or json.loads(reply) != {"jsonrpc": "2.0", "id": 0, "result": {}}:
                raise OSError("Sobelow MCP startup failed")
            yield dict(server, command=sys.executable,
                       args=["-I", "-B", str(Path(__file__).resolve()), str(requests), str(replies)])
        finally:
            writer.close()
            reader.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def relay(requests, replies):
    # Keep both pipes inside the runner's private temporary directory. Remove
    # their names once connected. A restart cannot silently take a new start.
    with ExitStack() as stack:
        writer = stack.enter_context(endpoint(requests, os.O_WRONLY, "wb"))
        reader = stack.enter_context(endpoint(replies, os.O_RDONLY, "rb"))
        requests.unlink()
        replies.unlink()
        streams = {sys.stdin.fileno(): writer.fileno(), reader.fileno(): sys.stdout.fileno()}
        while True:
            ready, _, _ = select.select(list(streams), [], [])
            for fd in ready:
                data = os.read(fd, 4096)
                if not data:
                    return
                while data:
                    data = data[os.write(streams[fd], data):]


if __name__ == "__main__":
    try:
        relay(Path(sys.argv[1]), Path(sys.argv[2]))
    except OSError:
        sys.exit(1)
