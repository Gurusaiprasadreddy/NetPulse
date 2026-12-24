"""Send alerts by email or Telegram, so they arrive while the dashboard is closed."""

import asyncio
from email.message import EmailMessage
import json
import logging
import smtplib
import ssl
from typing import Any
import urllib.error
import urllib.request

from app.core.config import Settings

logger = logging.getLogger(__name__)

SEVERITIES = ("low", "medium", "high", "critical")
BATCH_SECONDS = 10
MAX_LISTED = 10
TELEGRAM_API = "https://api.telegram.org"


class Notifier:
    """Collects alerts for a few seconds and sends them as one message, so a burst is not a flood of mails."""

    def __init__(self, settings: Settings, batch_seconds: float = BATCH_SECONDS) -> None:
        self._settings = settings
        self._batch_seconds = batch_seconds
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=200)
        self._task: asyncio.Task[None] | None = None
        self.last_error: str | None = None

    @property
    def channels(self) -> list[str]:
        s = self._settings
        found = []
        if s.smtp_host and s.alert_email_to:
            found.append("email")
        if s.telegram_bot_token and s.telegram_chat_id:
            found.append("telegram")
        return found

    def start(self) -> None:
        if self.channels:
            self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    def submit(self, alert: dict[str, Any]) -> None:
        """Queue one alert. Demo alerts and those below the chosen severity are not sent."""
        minimum = SEVERITIES.index(self._settings.notify_min_severity)
        if self._task is None or alert["is_sample"] or SEVERITIES.index(alert["severity"]) < minimum:
            return
        try:
            self._queue.put_nowait(alert)
        except asyncio.QueueFull:
            logger.warning("Too many alerts are waiting to be sent; one was skipped")

    async def _run(self) -> None:
        while True:
            alerts = [await self._queue.get()]
            await asyncio.sleep(self._batch_seconds)
            while not self._queue.empty():
                alerts.append(self._queue.get_nowait())
            count = len(alerts)
            title = f"NetPulse: {alerts[0]['summary']}" if count == 1 else f"NetPulse: {count} new alerts"
            lines = [f"[{a['severity'].upper()}] {a['summary']}\n{a['explanation']}" for a in alerts[:MAX_LISTED]]
            if count > MAX_LISTED:
                lines.append(f"and {count - MAX_LISTED} more in the dashboard")
            await self.send(title, "\n\n".join(lines))

    async def send(self, title: str, text: str) -> dict[str, str | None]:
        """Send to every configured channel. Returns the error per channel, or None if it worked."""
        results: dict[str, str | None] = {}
        for channel in self.channels:
            deliver = self._send_email if channel == "email" else self._send_telegram
            try:
                await asyncio.to_thread(deliver, title, text)
                results[channel] = None
            except Exception as exc:
                results[channel] = _explain(exc)
                logger.warning("Could not send by %s: %s", channel, results[channel])
        self.last_error = next((f"{c}: {e}" for c, e in results.items() if e), None)
        return results

    def _send_email(self, title: str, text: str) -> None:
        s = self._settings
        message = EmailMessage()
        message["Subject"] = " ".join(title.split())[:200]
        message["From"] = s.smtp_from or s.smtp_user or s.alert_email_to.split(",")[0].strip()
        message["To"] = s.alert_email_to
        message.set_content(text)
        context = ssl.create_default_context()
        if s.smtp_port == 465:
            server = smtplib.SMTP_SSL(s.smtp_host, s.smtp_port, timeout=15, context=context)
        else:
            server = smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=15)
        with server:
            if s.smtp_port != 465 and s.smtp_tls:
                server.starttls(context=context)
            if s.smtp_user:
                server.login(s.smtp_user, s.smtp_password)
            server.send_message(message)

    def _send_telegram(self, title: str, text: str) -> None:
        s = self._settings
        request = urllib.request.Request(
            f"{TELEGRAM_API}/bot{s.telegram_bot_token}/sendMessage",
            data=json.dumps({"chat_id": s.telegram_chat_id, "text": f"{title}\n\n{text}"[:4000]}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=15):
            pass


def _explain(exc: Exception) -> str:
    """A short reason. Never includes the request, because its address contains the bot token."""
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "the mail server rejected the user name or password"
    if isinstance(exc, urllib.error.HTTPError):
        return {401: "the bot token is wrong", 404: "the bot token is wrong", 400: "the chat ID is wrong",
                403: "the bot may not write to this chat. Send it a message first"}.get(exc.code, f"HTTP {exc.code}")
    if isinstance(exc, OSError):
        return f"no connection ({type(exc).__name__}). This network may block it"
    return type(exc).__name__
