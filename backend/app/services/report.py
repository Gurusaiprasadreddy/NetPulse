"""One session as a printable PDF report."""

from datetime import datetime
from typing import Any

from fpdf import FPDF

INK, MUTED, LINE, ACCENT = (24, 33, 46), (86, 99, 117), (217, 223, 231), (37, 125, 224)
MODES = {"live": "Live capture", "sample": "Demo (simulated traffic)", "pcap_replay": "Imported capture file"}
MAX_ALERTS = 40


def _text(value: Any) -> str:
    """The built-in PDF fonts only know Latin letters."""
    return str(value).encode("latin-1", "replace").decode("latin-1")


def _scale(value: float, units: tuple[str, ...]) -> str:
    for unit in units[:-1]:
        if value < 1000:
            return f"{value:.0f} {unit}" if unit == units[0] else f"{value:.1f} {unit}"
        value /= 1000
    return f"{value:.1f} {units[-1]}"


def _bytes(value: float) -> str:
    return _scale(value, ("B", "KB", "MB", "GB", "TB"))


def _bits(value: float) -> str:
    return _scale(value, ("bps", "Kbps", "Mbps", "Gbps"))


def _local(value: str) -> datetime:
    return datetime.fromisoformat(value).astimezone()


class _Report(FPDF):
    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Helvetica", size=8)
        self.set_text_color(*MUTED)
        self.cell(0, 6, f"NetPulse, page {self.page_no()} of {{nb}}", align="C")

    def heading(self, text: str) -> None:
        if self.will_page_break(40):
            self.add_page()
        self.ln(5)
        self.set_font("Helvetica", "B", 12)
        self.set_text_color(*INK)
        self.cell(0, 8, _text(text), new_x="LMARGIN", new_y="NEXT")

    def rows(self, header: tuple[str, ...], rows: list[tuple[str, ...]], widths: tuple[int, ...]) -> None:
        self.set_font("Helvetica", size=9)
        self.set_text_color(*INK)
        self.set_draw_color(*LINE)
        align = tuple("LEFT" if i == 0 else "RIGHT" for i in range(len(header)))
        with self.table(col_widths=widths, text_align=align, borders_layout="HORIZONTAL_LINES", line_height=6) as table:
            for row in [header, *rows]:
                table.row([_text(c) for c in row])

    def chart(self, timeline: list[dict[str, Any]], step_seconds: int) -> None:
        """Throughput over time, at most 170 points: each shows the peak of its interval."""
        step = max(1, -(-len(timeline) // 170))
        groups = [timeline[i : i + step] for i in range(0, len(timeline), step)]
        values = [max(p["bits_per_s"] for p in g) for g in groups]
        peak = max(values) or 1
        left, top, width, height = self.l_margin, self.get_y() + 6, self.epw, 40
        self.set_font("Helvetica", size=8)
        self.set_text_color(*MUTED)
        self.text(left, top - 2, f"Peak {_bits(peak)}{' (average of one minute)' if step_seconds == 60 else ''}")
        self.set_draw_color(*LINE)
        self.line(left, top, left + width, top)
        self.line(left, top + height, left + width, top + height)
        points = [
            (left + width * i / max(len(values) - 1, 1), top + height * (1 - v / peak)) for i, v in enumerate(values)
        ]
        self.set_draw_color(*ACCENT)
        self.set_line_width(0.4)
        if len(points) > 1:
            self.polyline(points)
        self.set_line_width(0.2)
        for t, align in ((timeline[0]["t"], "L"), (timeline[-1]["t"], "R")):
            self.set_xy(left, top + height + 1)
            self.cell(width, 5, f"{datetime.fromtimestamp(t):%H:%M:%S}", align=align)
        self.set_y(top + height + 7)


def build_report(detail: dict[str, Any]) -> bytes:
    session, totals = detail["session"], detail["totals"]
    packets = session["total_packets"] or totals["packet_count"]
    size = session["total_bytes"] or totals["byte_count"]
    alerts = detail["alerts"]
    started = _local(session["started_at"])

    pdf = _Report()
    pdf.set_title("NetPulse session report")
    pdf.set_auto_page_break(True, margin=16)
    pdf.add_page()
    pdf.set_text_color(*INK)
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 10, "NetPulse session report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", size=10)
    pdf.set_text_color(*MUTED)
    pdf.multi_cell(
        0, 5, _text(f"{session['name'] or 'Session'}. {MODES[session['mode']]}, {started:%d %B %Y, %H:%M}"),
        new_x="LMARGIN", new_y="NEXT",
    )

    pdf.heading("Summary")
    facts = [("Packets", f"{packets:,}"), ("Data", _bytes(size)),
             ("New connections (SYN)", f"{totals['syn_count']:,}"), ("Alerts", str(len(alerts)))]
    # The time inside an imported file is its own, not the moment of the import
    if session["ended_at"] and session["mode"] != "pcap_replay":
        minutes, seconds = divmod(round((_local(session["ended_at"]) - started).total_seconds()), 60)
        facts.insert(0, ("Length", f"{minutes} min {seconds} s"))
    pdf.rows(("Measure", "Value"), facts, (60, 40))

    if detail["timeline"]:
        pdf.heading("Throughput")
        pdf.chart(detail["timeline"], detail["step_seconds"])
        pdf.heading("Protocols")
        total = sum(detail["protocols"].values()) or 1
        pdf.rows(("Protocol", "Packets", "Share"),
                 [(name.title() if name == "OTHER" else name, f"{n:,}", f"{n / total:.1%}")
                  for name, n in detail["protocols"].items()], (40, 30, 30))
        pdf.heading("Busiest hosts")
        pdf.rows(("Address", "Sent", "Received"),
                 [(h["ip"], _bytes(h["sent"]), _bytes(h["received"])) for h in detail["top_hosts"]], (50, 25, 25))

    pdf.heading("Alerts")
    if not alerts:
        pdf.set_font("Helvetica", size=10)
        pdf.cell(0, 6, "None. No detection rule was triggered.", new_x="LMARGIN", new_y="NEXT")
    for alert in alerts[:MAX_ALERTS]:
        if pdf.will_page_break(24):
            pdf.add_page()
        pdf.set_text_color(*INK)
        pdf.set_font("Helvetica", "B", 10)
        pdf.multi_cell(0, 5, _text(alert["summary"]), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", size=9)
        pdf.set_text_color(*MUTED)
        when = _local(alert["detected_at"])
        pdf.multi_cell(0, 4.5, _text(f"{alert['severity'].title()}, {when:%H:%M:%S}. {alert['explanation']}"), align="L",
                       new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)
    if len(alerts) > MAX_ALERTS:
        pdf.cell(0, 6, f"{len(alerts) - MAX_ALERTS} more alerts are listed in the dashboard.")
    return bytes(pdf.output())
