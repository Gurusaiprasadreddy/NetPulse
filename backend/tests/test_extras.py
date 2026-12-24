"""Alert messages, IP owners and the PDF report."""

import asyncio
import gzip
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socketserver
import threading

import pytest

from app.core.config import Settings
import app.services.notify as notify
from app.services.ipinfo import IpInfo
from app.services.notify import Notifier
from app.services.report import build_report


def _alert(summary: str, severity: str = "high", is_sample: bool = False) -> dict:
    return {"summary": summary, "severity": severity, "is_sample": is_sample, "explanation": "Why it matters."}


class _FakeMailServer(socketserver.StreamRequestHandler):
    """Just enough SMTP to accept one message."""

    def handle(self) -> None:
        self.wfile.write(b"220 test\r\n")
        while line := self.rfile.readline():
            if line.upper().startswith(b"DATA"):
                self.wfile.write(b"354 go\r\n")
                body = b""
                while (part := self.rfile.readline()) != b".\r\n":
                    body += part
                self.server.mails.append(body.decode())  # type: ignore[attr-defined]
            elif line.upper().startswith(b"QUIT"):
                self.wfile.write(b"221 bye\r\n")
                return
            self.wfile.write(b"250 ok\r\n")


async def test_email_groups_a_burst_and_skips_demo_and_minor_alerts() -> None:
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), _FakeMailServer) as server:
        server.mails = []  # type: ignore[attr-defined]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        notifier = Notifier(Settings(
            _env_file=None, smtp_host="127.0.0.1", smtp_port=server.server_address[1], smtp_tls=False,
            smtp_from="netpulse@example.com", alert_email_to="me@example.com",
        ), batch_seconds=0.2)
        notifier.start()
        for alert in (_alert("Port scan"), _alert("SYN flood", "critical"), _alert("Slow ping", "low"),
                      _alert("Simulated", is_sample=True)):
            notifier.submit(alert)
        await asyncio.sleep(1.5)
        await notifier.stop()
        server.shutdown()
    assert notifier.last_error is None
    [mail] = server.mails  # type: ignore[attr-defined]
    assert "Subject: NetPulse: 2 new alerts" in mail
    assert "Port scan" in mail and "[CRITICAL] SYN flood" in mail
    assert "Slow ping" not in mail and "Simulated" not in mail


async def test_telegram_sends_and_never_leaks_the_token(monkeypatch) -> None:
    received: list[tuple[str, dict]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            received.append((self.path, body))
            self.send_response(200 if body["chat_id"] == "42" else 400)
            self.end_headers()

        def log_message(self, *args) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(notify, "TELEGRAM_API", f"http://127.0.0.1:{server.server_port}")
    settings = {"_env_file": None, "telegram_bot_token": "SECRET", "smtp_host": "", "alert_email_to": ""}
    assert await Notifier(Settings(**settings, telegram_chat_id="42")).send("Title", "Text") == {"telegram": None}
    assert received[0] == ("/botSECRET/sendMessage", {"chat_id": "42", "text": "Title\n\nText"})
    wrong = await Notifier(Settings(**settings, telegram_chat_id="1")).send("Title", "Text")
    assert wrong == {"telegram": "the chat ID is wrong"}
    server.shutdown()
    server.server_close()
    offline = Notifier(Settings(**settings, telegram_chat_id="42"))
    await offline.send("Title", "Text")
    assert "no connection" in (offline.last_error or "") and "SECRET" not in (offline.last_error or "")


def test_ip_owner_lookup(tmp_path) -> None:
    path = tmp_path / "ip.tsv.gz"
    with gzip.open(path, "wt", encoding="utf-8") as f:
        f.write("1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUD \"ONE\"\n1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n"
                "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n2001:4860::\t2001:4860:ffff:ffff:ffff:ffff:ffff:ffff\t15169\tUS\tGOOGLE\n")
    info = IpInfo()
    assert info.lookup("8.8.8.8") == {"country": None, "owner": None}  # nothing loaded yet
    info.load(path)
    assert info.ready
    assert info.lookup("8.8.8.8") == {"country": "US", "owner": "GOOGLE"}
    assert info.lookup("2001:4860:4860::8888")["owner"] == "GOOGLE"
    assert info.lookup("1.0.0.255")["owner"] == 'CLOUD "ONE"'
    for unknown in ("0.0.0.1", "1.0.1.5", "9.9.9.9", "::1"):
        assert info.lookup(unknown)["owner"] is None
    path.write_bytes(b"not gzip")
    broken = IpInfo()
    broken.load(path)
    assert not broken.ready


@pytest.mark.parametrize("points", [0, 1, 900])
def test_pdf_report_handles_empty_and_long_sessions(points: int) -> None:
    counters = {"packet_count": 5, "byte_count": 900, "syn_count": 1}
    pdf = build_report({
        "session": {"name": "Wi-Fi → 网络", "mode": "live", "started_at": "2026-01-01T10:00:00+00:00",
                    "ended_at": "2026-01-01T10:15:00+00:00", "total_packets": 5, "total_bytes": 900},
        "totals": counters, "step_seconds": 60 if points > 100 else 1, "timeline": [{"t": 1767261600 + i, "bits_per_s": i * 1000} for i in range(points)],
        "protocols": {"TCP": 5, "UDP": 0, "OTHER": 0}, "top_hosts": [{"ip": "10.0.0.1", "sent": 1, "received": 2}],
        "alerts": [{"summary": "SYN → flood", "severity": "high", "explanation": "x" * 400,
                    "detected_at": "2026-01-01T10:00:05+00:00"}] * (points // 15),
    })
    assert pdf.startswith(b"%PDF")
