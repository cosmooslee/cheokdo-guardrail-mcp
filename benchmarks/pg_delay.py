"""Compare a four-process ledger with a shared local queue under delayed WAL feedback.

Only the disposable loopback receiver uses the delay. This models the cost
of waiting on acknowledgements, not all effects of a real network.
"""
import argparse
from contextlib import contextmanager, suppress
import socket
import socketserver
from threading import Thread
import time

from benchmarks.pg_ha import Cluster
from benchmarks.pg_soak import run


@contextmanager
def delay_feedback(writer_port, delay_ms):
    def forward(reader, writer, delay=0):
        try:
            while data := reader.recv(65536):
                if delay:
                    time.sleep(delay / 1000)
                writer.sendall(data)
        except (ConnectionError, OSError):
            # Either disposable endpoint can shut down first.
            pass
        finally:
            with suppress(OSError):
                writer.shutdown(socket.SHUT_RDWR)

    class Link(socketserver.BaseRequestHandler):
        def handle(self):
            with socket.create_connection(("127.0.0.1", writer_port), timeout=3) as writer:
                writer.settimeout(None)
                for conn in (writer, self.request):
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                wal = Thread(target=forward, args=(writer, self.request), daemon=True)
                wal.start()
                forward(self.request, writer, delay_ms)
                wal.join(timeout=3)

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Link) as server:
        server.daemon_threads = True
        thread = Thread(target=server.serve_forever, args=(.05,), daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join(timeout=3)


class TestLink(Cluster):
    def __init__(self, delay):
        super().__init__(tuned=True)
        self.delay = delay

    def _stream_port(self):
        return self._stack.enter_context(delay_feedback(super()._stream_port(), self.delay))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--delay-ms", type=int, default=2, choices=range(1, 21))
    args = parser.parse_args()
    if not 1 <= args.seconds <= 120:
        parser.error("use 1..120 seconds per condition")
    for delay in (0, args.delay_ms):
        with TestLink(delay) as cluster:
            # Same forwarding path for the zero-delay control. Reverse
            # process order for the second pair to vary which starts cold.
            for shared in ([True, False] if delay else [False, True]):
                print("WAL feedback delay per read (ms)", delay, flush=True)
                run(cluster.dsn, seconds=args.seconds, period_ms=50, require_sync=True,
                    shared_writer=shared)
