"""Generate REAL but harmless test traffic on this computer only (127.0.0.1).

1. In NetPulse choose "Loopback (this computer only)" and press Start capture.
2. In a terminal:  python backend/tools/traffic_lab.py scan

Scenarios: web, scan, dns, spike (needs about 30 seconds of capture first), all
There is no option to target another machine: scanning systems without permission is illegal.
"""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import struct
import threading
import time
import urllib.request

HOST = "127.0.0.1"


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"NetPulse lab page\n" * 50
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


def web() -> None:
    """Normal behaviour: 20 HTTP requests. Expect complete handshakes and no alert."""
    server = ThreadingHTTPServer((HOST, 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for _ in range(20):
        urllib.request.urlopen(f"http://{HOST}:{server.server_port}/", timeout=3).read()
        time.sleep(0.1)
    server.shutdown()


def scan() -> None:
    """Try 60 ports. Expect a port scan alert."""
    for port in range(20000, 20060):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setblocking(False)
            s.connect_ex((HOST, port))
            time.sleep(0.05)


def dns() -> None:
    """Send 300 DNS questions to a port where nothing answers. Expect a DNS burst alert."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for i in range(300):
            label = f"lab-{i}".encode()
            name = bytes([len(label)]) + label + b"\x07example\x07invalid\x00"
            s.sendto(struct.pack("!6H", i, 0x0100, 1, 0, 0, 0) + name + struct.pack("!2H", 1, 1), (HOST, 53))
            time.sleep(0.01)


def spike() -> None:
    """Move about 5 MB/s for 6 seconds. Expect a traffic spike alert."""
    with socket.create_server((HOST, 0)) as server:
        def drain() -> None:
            conn, _ = server.accept()
            with conn:
                while conn.recv(1 << 16):
                    pass

        threading.Thread(target=drain, daemon=True).start()
        with socket.create_connection(server.getsockname()) as c:
            end = time.time() + 6
            while time.time() < end:
                c.sendall(bytes(50_000))
                time.sleep(0.01)


SCENARIOS = {f.__name__: f for f in (web, scan, dns, spike)}

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scenario", choices=[*SCENARIOS, "all"])
    choice = parser.parse_args().scenario
    for name in SCENARIOS if choice == "all" else [choice]:
        print(f"{name}: {SCENARIOS[name].__doc__}")
        SCENARIOS[name]()
        time.sleep(1)
