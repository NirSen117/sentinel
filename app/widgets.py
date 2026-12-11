"""Reusable enterprise UI components and live QPainter visualizations."""
from __future__ import annotations

import math
import time
from collections import deque
from typing import Any

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen, QPolygonF
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QProgressBar, QToolTip, QVBoxLayout, QWidget,
)

from app.theme import PALETTE, format_bps, format_bytes


class MetricCard(QFrame):
    """Compact enterprise KPI card with icon, label, large numerical value, status, and optional delta."""

    def __init__(
        self,
        title: str,
        value: str = "0",
        status: str = "",
        icon: str = "◈",
        accent: str = PALETTE["accent"],
    ):
        super().__init__()
        self.setObjectName("card")
        self._accent = accent
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(4)

        top = QHBoxLayout()
        top.setSpacing(6)
        self.icon_label = QLabel(icon)
        self.icon_label.setStyleSheet(
            f"color:{accent}; font-size:10pt; font-weight:700; "
            f"background:{PALETTE['bg_secondary']}; border:1px solid {PALETTE['border']}; "
            f"border-radius:4px; padding:1px 5px;"
        )
        self.title_label = QLabel(title)
        self.title_label.setStyleSheet(f"color:{PALETTE['text_secondary']}; font-size:8.5pt; font-weight:600;")
        self.delta_label = QLabel("")
        self.delta_label.setVisible(False)
        self.delta_label.setStyleSheet(f"color:{PALETTE['text_muted']}; font-size:8pt; font-weight:600;")
        top.addWidget(self.icon_label)
        top.addWidget(self.title_label, 1)
        top.addWidget(self.delta_label)
        root.addLayout(top)

        self.value_label = QLabel(value)
        self.value_label.setStyleSheet(f"font-size:19pt; font-weight:700; color:{PALETTE['text']};")
        root.addWidget(self.value_label)

        self.status_label = QLabel(status)
        self.status_label.setObjectName("muted")
        self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet(f"color:{PALETTE['text_muted']}; font-size:8pt;")
        root.addWidget(self.status_label)

    def set_data(
        self,
        value: str,
        status: str | None = None,
        delta: str | None = None,
        tone: str | None = None,
    ) -> None:
        self.value_label.setText(value)
        if status is not None:
            self.status_label.setText(status)
        if delta:
            self.delta_label.setText(delta)
            self.delta_label.setVisible(True)
        else:
            self.delta_label.setVisible(False)
        if tone:
            color = PALETTE.get(tone, tone)
            self.value_label.setStyleSheet(f"font-size:19pt; font-weight:700; color:{color};")
        else:
            self.value_label.setStyleSheet(f"font-size:19pt; font-weight:700; color:{PALETTE['text']};")


class PanelFrame(QFrame):
    """Structured enterprise panel with subtle header and body layout."""

    def __init__(self, title: str, subtitle: str = ""):
        super().__init__()
        self.setObjectName("panel")
        self.outer = QVBoxLayout(self)
        self.outer.setContentsMargins(14, 12, 14, 12)
        self.outer.setSpacing(10)

        self.header = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("sectionTitle")
        title_box.addWidget(self.title_label)
        self.subtitle_label = QLabel(subtitle)
        self.subtitle_label.setObjectName("muted")
        self.subtitle_label.setStyleSheet(f"color:{PALETTE['text_muted']}; font-size:8pt;")
        self.subtitle_label.setVisible(bool(subtitle))
        title_box.addWidget(self.subtitle_label)
        self.header.addLayout(title_box, 1)
        self.outer.addLayout(self.header)


def make_badge(text: str, tone: str = "muted") -> QLabel:
    colors = {
        "success": (PALETTE["success"], "#142D24", "#235340"),
        "accent": (PALETTE["accent"], "#153D36", "#236459"),
        "warning": (PALETTE["warning"], "#2F2715", "#5C4B22"),
        "danger": (PALETTE["danger"], "#2F191C", "#5E2D33"),
        "info": (PALETTE["info"], "#162638", "#2B4A6E"),
        "muted": (PALETTE["text_secondary"], PALETTE["bg_secondary"], PALETTE["border"]),
    }
    fg, bg, border = colors.get(tone, colors["muted"])
    lbl = QLabel(text)
    lbl.setStyleSheet(
        f"color:{fg}; background:{bg}; border:1px solid {border}; "
        f"border-radius:4px; padding:2px 7px; font-size:7.5pt; font-weight:700;"
    )
    return lbl


class ShapBarChart(QWidget):
    """Dependency-free SHAP bar chart styled in the enterprise palette."""

    def __init__(self, title: str, signed: bool = False):
        super().__init__()
        self.title = title
        self.signed = signed
        self.rows: list[tuple[str, float]] = []
        self.setMinimumHeight(310)
        self.setObjectName("shapChart")

    def set_rows(self, rows) -> None:
        self.rows = list(rows or [])[:12]
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), QColor(PALETTE["bg_secondary"]))
        painter.setPen(QPen(QColor(PALETTE["border"]), 1))
        painter.drawRoundedRect(self.rect().adjusted(0, 0, -1, -1), 5, 5)
        painter.setPen(QColor(PALETTE["text"]))
        painter.setFont(QFont("Inter", 9, QFont.Weight.DemiBold))
        painter.drawText(14, 24, self.title)
        if not self.rows:
            painter.setPen(QColor(PALETTE["text_muted"]))
            painter.setFont(QFont("Inter", 9))
            painter.drawText(14, 54, "Run an explanation to display SHAP feature attributions.")
            painter.end()
            return
        top, row_h = 44, 21
        label_w = max(120, min(200, self.width() // 3))
        bar_left, bar_right = label_w + 14, self.width() - 80
        usable = max(40, bar_right - bar_left)
        values = [float(row[1]) for row in self.rows]
        max_abs = max(max(abs(v) for v in values), 1e-12)
        mid = bar_left + usable // 2
        painter.setFont(QFont("Inter", 8))
        for index, (feature, value) in enumerate(self.rows):
            y = top + index * row_h
            if y + row_h > self.height() - 8:
                break
            painter.setPen(QColor(PALETTE["text_secondary"]))
            text = str(feature)
            if len(text) > 26:
                text = text[:23] + "..."
            painter.drawText(12, y + 14, text)
            if self.signed:
                painter.setPen(QColor(PALETTE["border"]))
                painter.drawLine(mid, y + 2, mid, y + 17)
                length = max(2, int((usable / 2 - 4) * abs(value) / max_abs))
                x = mid - length if value < 0 else mid
            else:
                length = max(2, int((usable - 4) * max(0.0, value) / max_abs))
                x = bar_left
            painter.setPen(Qt.PenStyle.NoPen)
            color = PALETTE["accent"] if (not self.signed or value >= 0) else PALETTE["danger"]
            painter.setBrush(QColor(color))
            painter.drawRoundedRect(x, y + 4, length, 11, 3, 3)
            painter.setPen(QColor(PALETTE["text_muted"]))
            painter.drawText(bar_right + 8, y + 14, f"{value:.4g}")
        painter.end()


class CompactLiveTrafficChart(QWidget):
    """Continuously updating miniature traffic chart for Security Overview."""

    clicked = Signal()

    def __init__(self):
        super().__init__()
        self.samples: deque[tuple[float, float, float, float, int, int]] = deque(maxlen=90)
        self.setMinimumHeight(155)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def add_sample(
        self,
        packets_per_second: float,
        inbound_bps: float,
        outbound_bps: float = 0.0,
        active_flows: int = 0,
        detections: int = 0,
    ) -> None:
        self.samples.append((
            time.time(),
            max(0.0, float(packets_per_second)),
            max(0.0, float(inbound_bps)),
            max(0.0, float(outbound_bps)),
            int(active_flows),
            int(detections),
        ))
        self.update()

    def mousePressEvent(self, event) -> None:
        self.clicked.emit()
        super().mousePressEvent(event)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), QColor(PALETTE["bg_secondary"]))
        painter.setPen(QPen(QColor(PALETTE["border"]), 1))
        painter.drawRoundedRect(self.rect().adjusted(0, 0, -1, -1), 5, 5)
        if not self.samples:
            painter.setPen(QColor(PALETTE["text_muted"]))
            painter.drawText(14, 34, "No live capture samples yet · start authorized capture to stream throughput")
            painter.end()
            return
        left, right, top, bottom = 54, self.width() - 16, 28, self.height() - 22
        w = max(20, right - left)
        h = max(20, bottom - top)

        max_bps = max(max(max(s[2], s[3]) for s in self.samples), 100.0)
        for frac in (0.0, 0.5, 1.0):
            y = int(bottom - frac * h)
            painter.setPen(QPen(QColor(PALETTE["border_subtle"]), 1, Qt.PenStyle.DashLine))
            painter.drawLine(left, y, right, y)
            painter.setPen(QColor(PALETTE["text_muted"]))
            painter.setFont(QFont("Inter", 7))
            painter.drawText(6, y + 4, format_bps(max_bps * frac))

        count = len(self.samples)
        step = w / max(count - 1, 1)
        for idx_col, color in ((2, PALETTE["success"]), (3, PALETTE["info"])):
            pts = [
                QPointF(left + i * step, bottom - (s[idx_col] / max_bps) * h)
                for i, s in enumerate(self.samples)
            ]
            if len(pts) >= 2:
                path = QPainterPath(pts[0])
                for p in pts[1:]:
                    path.lineTo(p)
                painter.setPen(QPen(QColor(color), 1.8))
                painter.drawPath(path)

        # Detection markers
        for i, s in enumerate(self.samples):
            if s[5] > 0:
                x = int(left + i * step)
                painter.setPen(QPen(QColor(PALETTE["danger"]), 1.5))
                painter.drawLine(x, top, x, bottom)

        latest = self.samples[-1]
        painter.setFont(QFont("Inter", 8))
        painter.setPen(QColor(PALETTE["success"]))
        painter.drawText(left, 16, f"In: {format_bps(latest[2])}")
        painter.setPen(QColor(PALETTE["info"]))
        painter.drawText(left + 115, 16, f"Out: {format_bps(latest[3])}")
        painter.setPen(QColor(PALETTE["text_secondary"]))
        painter.drawText(left + 230, 16, f"{latest[1]:.1f} pkt/s · {latest[4]} flows")
        painter.end()


class MainLiveTrafficChart(QWidget):
    """Full-width real-time traffic time-series chart with selectable windows, markers, and hover tooltips."""

    WINDOWS = {
        "30s": 30,
        "1m": 60,
        "5m": 300,
        "15m": 900,
        "1h": 3600,
    }

    def __init__(self):
        super().__init__()
        self.samples: deque[dict[str, Any]] = deque(maxlen=3600)
        self.window_label = "1m"
        self.paused = False
        self.frozen_snapshot: list[dict[str, Any]] = []
        self.interface_name = "None selected"
        self.capture_status = "Stopped"
        self._hover_pos: QPointF | None = None
        self.setMinimumHeight(290)
        self.setMouseTracking(True)

    def set_window(self, label: str) -> None:
        if label in self.WINDOWS:
            self.window_label = label
            self.update()

    def set_paused(self, paused: bool) -> None:
        self.paused = paused
        if paused:
            self.frozen_snapshot = list(self.samples)
        else:
            self.frozen_snapshot = []
        self.update()

    def set_context(self, interface_name: str, capture_status: str) -> None:
        self.interface_name = interface_name or "Default"
        self.capture_status = capture_status
        self.update()

    def add_sample(
        self,
        packets_per_second: float,
        inbound_bps: float,
        outbound_bps: float,
        active_flows: int = 0,
        detections: int = 0,
        drifts: int = 0,
        timestamp: float | None = None,
    ) -> None:
        in_bps = max(0.0, float(inbound_bps))
        out_bps = max(0.0, float(outbound_bps))
        self.samples.append({
            "ts": float(timestamp or time.time()),
            "pps": max(0.0, float(packets_per_second)),
            "in_bps": in_bps,
            "out_bps": out_bps,
            "total_bps": in_bps + out_bps,
            "flows": int(active_flows),
            "detections": int(detections),
            "drifts": int(drifts),
        })
        if not self.paused:
            self.update()

    def clear(self) -> None:
        self.samples.clear()
        self.frozen_snapshot = []
        self.update()

    def _visible_samples(self) -> list[dict[str, Any]]:
        source = self.frozen_snapshot if self.paused else list(self.samples)
        if not source:
            return []
        cutoff = source[-1]["ts"] - self.WINDOWS[self.window_label]
        filtered = [s for s in source if s["ts"] >= cutoff]
        return filtered or source[-2:]

    def mouseMoveEvent(self, event) -> None:
        self._hover_pos = event.position()
        visible = self._visible_samples()
        if visible:
            left, right = 68, self.width() - 20
            if left <= self._hover_pos.x() <= right and len(visible) >= 1:
                ratio = (self._hover_pos.x() - left) / max(1, right - left)
                idx = min(len(visible) - 1, max(0, round(ratio * (len(visible) - 1))))
                sample = visible[idx]
                stamp = time.strftime("%H:%M:%S", time.localtime(sample["ts"]))
                tip = (
                    f"Time: {stamp}\n"
                    f"Incoming: {format_bps(sample['in_bps'])}\n"
                    f"Outgoing: {format_bps(sample['out_bps'])}\n"
                    f"Total: {format_bps(sample['total_bps'])}\n"
                    f"Packets/s: {sample['pps']:.1f}  |  Flows: {sample['flows']}\n"
                    f"Detections: {sample['detections']}  |  Drift signals: {sample['drifts']}"
                )
                QToolTip.showText(event.globalPosition().toPoint(), tip, self)
        self.update()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event) -> None:
        self._hover_pos = None
        self.update()
        super().leaveEvent(event)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), QColor(PALETTE["bg_secondary"]))
        painter.setPen(QPen(QColor(PALETTE["border"]), 1))
        painter.drawRoundedRect(self.rect().adjusted(0, 0, -1, -1), 6, 6)

        # Top legend & status strip inside canvas
        painter.setFont(QFont("Inter", 8, QFont.Weight.DemiBold))
        x_cursor = 16
        for label, color in (
            ("Incoming", PALETTE["success"]),
            ("Outgoing", PALETTE["info"]),
            ("Total", PALETTE["text_secondary"]),
            ("Alert Marker", PALETTE["danger"]),
            ("Drift Indicator", PALETTE["warning"]),
        ):
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(color))
            painter.drawRoundedRect(x_cursor, 13, 9, 9, 2, 2)
            painter.setPen(QColor(PALETTE["text_secondary"]))
            painter.drawText(x_cursor + 14, 21, label)
            x_cursor += 24 + len(label) * 6

        right_info = f"NIC: {self.interface_name} · {self.capture_status} · Window: {self.window_label}"
        if self.paused:
            right_info += " [PAUSED]"
        painter.setPen(QColor(PALETTE["text_muted"]))
        painter.drawText(max(x_cursor + 12, self.width() - 420), 21, right_info)

        visible = self._visible_samples()
        if not visible:
            painter.setPen(QColor(PALETTE["text_muted"]))
            painter.setFont(QFont("Inter", 9))
            painter.drawText(
                20, 66,
                "Waiting for authorized live capture samples · real throughput, packets/sec, and markers will stream here.",
            )
            painter.end()
            return

        left, right, top, bottom = 68, self.width() - 22, 38, self.height() - 32
        w = max(30, right - left)
        h = max(30, bottom - top)
        max_bps = max(max(s["total_bps"] for s in visible), 100.0) * 1.12
        max_pps = max(max(s["pps"] for s in visible), 1.0)

        # Horizontal grid + Y-axis labels
        painter.setFont(QFont("Inter", 7))
        for step_idx in range(5):
            frac = step_idx / 4.0
            y = int(bottom - frac * h)
            painter.setPen(QPen(QColor(PALETTE["border_subtle"]), 1, Qt.PenStyle.DashLine))
            painter.drawLine(left, y, right, y)
            painter.setPen(QColor(PALETTE["text_muted"]))
            painter.drawText(8, y + 4, format_bps(max_bps * frac))

        painter.setPen(QPen(QColor(PALETTE["border"]), 1))
        painter.drawLine(left, top, left, bottom)
        painter.drawLine(left, bottom, right, bottom)

        count = len(visible)
        step = w / max(count - 1, 1)

        # Draw total (thin), incoming (teal/green + fill), outgoing (blue + fill)
        for key, color, width, alpha_fill in (
            ("total_bps", PALETTE["text_secondary"], 1.2, 0),
            ("out_bps", PALETTE["info"], 2.0, 26),
            ("in_bps", PALETTE["success"], 2.2, 34),
        ):
            pts = [
                QPointF(left + i * step, bottom - (s[key] / max_bps) * h)
                for i, s in enumerate(visible)
            ]
            if len(pts) >= 2:
                line_path = QPainterPath(pts[0])
                for p in pts[1:]:
                    line_path.lineTo(p)
                if alpha_fill > 0:
                    fill_path = QPainterPath(line_path)
                    fill_path.lineTo(pts[-1].x(), bottom)
                    fill_path.lineTo(pts[0].x(), bottom)
                    fill_path.closeSubpath()
                    fill_color = QColor(color)
                    fill_color.setAlpha(alpha_fill)
                    painter.setPen(Qt.PenStyle.NoPen)
                    painter.setBrush(fill_color)
                    painter.drawPath(fill_path)
                painter.setPen(QPen(QColor(color), width))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawPath(line_path)

        # Detection & Drift markers
        for i, s in enumerate(visible):
            x = left + i * step
            if s["drifts"] > 0:
                painter.setPen(QPen(QColor(PALETTE["warning"]), 1.4, Qt.PenStyle.DotLine))
                painter.drawLine(int(x), top + 2, int(x), bottom)
                painter.setBrush(QColor(PALETTE["warning"]))
                painter.setPen(Qt.PenStyle.NoPen)
                painter.drawEllipse(QPointF(x, top + 6), 3.5, 3.5)
            if s["detections"] > 0:
                painter.setPen(QPen(QColor(PALETTE["danger"]), 1.6))
                painter.drawLine(int(x), top + 2, int(x), bottom)
                painter.setBrush(QColor(PALETTE["danger"]))
                painter.setPen(Qt.PenStyle.NoPen)
                tri = QPolygonF([QPointF(x, top + 12), QPointF(x - 4, top + 3), QPointF(x + 4, top + 3)])
                painter.drawPolygon(tri)

        # X-axis timestamps
        painter.setPen(QColor(PALETTE["text_muted"]))
        painter.setFont(QFont("Inter", 7))
        ticks = min(6, count)
        for t_idx in range(ticks):
            idx = round(t_idx * (count - 1) / max(ticks - 1, 1))
            x = int(left + idx * step)
            stamp = time.strftime("%H:%M:%S", time.localtime(visible[idx]["ts"]))
            painter.drawText(max(left, min(right - 46, x - 20)), self.height() - 10, stamp)

        # Latest readout + PPS badge
        latest = visible[-1]
        readout = f"Live: In {format_bps(latest['in_bps'])} · Out {format_bps(latest['out_bps'])} · {latest['pps']:.1f} pkt/s (peak {max_pps:.1f})"
        painter.setPen(QColor(PALETTE["text_secondary"]))
        painter.drawText(right - 340, top + 14, readout)

        # Hover crosshair
        if self._hover_pos and left <= self._hover_pos.x() <= right:
            hx = int(self._hover_pos.x())
            painter.setPen(QPen(QColor(PALETTE["border"]), 1, Qt.PenStyle.DashLine))
            painter.drawLine(hx, top, hx, bottom)
        painter.end()


class SecurityActivity24hChart(QWidget):
    """Last 24 hours multi-category activity chart driven strictly by stored events + live metrics."""

    def __init__(self):
        super().__init__()
        self.detection_buckets = [0] * 24
        self.suspicious_buckets = [0] * 24
        self.drift_buckets = [0] * 24
        self.setMinimumHeight(195)

    def set_buckets(
        self,
        detections: list[int],
        suspicious_flows: list[int],
        drifts: list[int],
    ) -> None:
        self.detection_buckets = [max(0, int(v)) for v in detections[:24]]
        self.suspicious_buckets = [max(0, int(v)) for v in suspicious_flows[:24]]
        self.drift_buckets = [max(0, int(v)) for v in drifts[:24]]
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), QColor(PALETTE["bg_secondary"]))
        painter.setPen(QPen(QColor(PALETTE["border"]), 1))
        painter.drawRoundedRect(self.rect().adjusted(0, 0, -1, -1), 5, 5)

        painter.setFont(QFont("Inter", 8))
        x_cur = 12
        for label, color in (
            ("Detection events", PALETTE["accent"]),
            ("Suspicious flows", PALETTE["danger"]),
            ("Drift events", PALETTE["warning"]),
        ):
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(color))
            painter.drawRoundedRect(x_cur, 11, 8, 8, 2, 2)
            painter.setPen(QColor(PALETTE["text_secondary"]))
            painter.drawText(x_cur + 12, 19, label)
            x_cur += 16 + len(label) * 6

        totals = [
            d + s + dr
            for d, s, dr in zip(self.detection_buckets, self.suspicious_buckets, self.drift_buckets)
        ]
        if not totals or not any(totals):
            painter.setPen(QColor(PALETTE["text_muted"]))
            painter.drawText(14, 52, "No stored security activity in the last 24 hours")
            painter.end()
            return

        left, right, top, bottom = 34, self.width() - 14, 34, self.height() - 24
        max_val = max(totals)
        for frac in (0.0, 0.5, 1.0):
            y = int(bottom - frac * (bottom - top))
            painter.setPen(QPen(QColor(PALETTE["border_subtle"]), 1, Qt.PenStyle.DashLine))
            painter.drawLine(left, y, right, y)
            painter.setPen(QColor(PALETTE["text_muted"]))
            painter.setFont(QFont("Inter", 7))
            painter.drawText(6, y + 4, str(round(max_val * frac)))

        gap = 3
        n = len(totals)
        bar_w = max(4, (right - left - gap * (n - 1)) // max(n, 1))
        avail_h = max(12, bottom - top)
        painter.setPen(Qt.PenStyle.NoPen)
        for i in range(n):
            x = left + i * (bar_w + gap)
            y_cursor = bottom
            for val, color in (
                (self.detection_buckets[i], PALETTE["accent"]),
                (self.suspicious_buckets[i], PALETTE["danger"]),
                (self.drift_buckets[i], PALETTE["warning"]),
            ):
                if val <= 0:
                    continue
                seg_h = max(2, int(avail_h * val / max_val))
                y_cursor -= seg_h
                painter.setBrush(QColor(color))
                painter.drawRect(x, y_cursor, bar_w, seg_h)
            if totals[i] == 0:
                painter.setBrush(QColor(PALETTE["border_subtle"]))
                painter.drawRect(x, bottom - 2, bar_w, 2)

        painter.setPen(QColor(PALETTE["text_muted"]))
        painter.setFont(QFont("Inter", 7))
        painter.drawText(left, self.height() - 7, "-24h")
        painter.drawText((left + right) // 2 - 12, self.height() - 7, "-12h")
        painter.drawText(right - 24, self.height() - 7, "Now")
        painter.end()


class NetworkCommunicationMap(QWidget):
    """Real observed endpoint communication graph with local/remote classification, volume edge thickness, and limits."""

    MAX_NODES = 20
    MAX_EDGES = 36

    def __init__(self):
        super().__init__()
        self.links: deque[tuple[str, str, str]] = deque(maxlen=60)
        self._edges: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._node_stats: dict[str, dict[str, Any]] = {}
        self._positions: dict[str, tuple[int, int]] = {}
        self._local_ips: set[str] = {"127.0.0.1", "::1"}
        self.setMinimumHeight(290)
        self.setMouseTracking(True)

    def set_local_ips(self, ips: set[str] | list[str]) -> None:
        self._local_ips = set(ips) | {"127.0.0.1", "::1"}

    def add_flow(
        self,
        source: str,
        destination: str,
        protocol: str,
        byte_count: int = 64,
        suspicious: bool = False,
    ) -> None:
        src = str(source)
        dst = str(destination)
        proto = str(protocol)
        self.links.append((src, dst, proto))
        key = (src, dst, proto)
        edge = self._edges.setdefault(key, {"src": src, "dst": dst, "protocol": proto, "bytes": 0, "count": 0, "suspicious": False, "last_seen": 0.0})
        edge["bytes"] += max(1, int(byte_count))
        edge["count"] += 1
        edge["suspicious"] = edge["suspicious"] or bool(suspicious)
        edge["last_seen"] = time.time()

        for ip in (src, dst):
            node = self._node_stats.setdefault(ip, {"bytes": 0, "flows": 0, "suspicious": False, "local": self._is_local(ip)})
            node["bytes"] += max(1, int(byte_count))
            node["flows"] += 1
            node["suspicious"] = node["suspicious"] or bool(suspicious)

        if len(self._edges) > 120:
            ranked = sorted(self._edges.items(), key=lambda item: (item[1]["suspicious"], item[1]["bytes"], item[1]["last_seen"]), reverse=True)
            self._edges = dict(ranked[:80])
            # Keep endpoint history aligned with the retained edge set. Without
            # this prune, long captures with changing peers grow node state
            # without bound even though the visible map itself is capped.
            retained_ips = {
                ip
                for edge in self._edges.values()
                for ip in (edge["src"], edge["dst"])
            }
            self._node_stats = {
                ip: stats for ip, stats in self._node_stats.items()
                if ip in retained_ips
            }
        self.update()

    def _is_local(self, ip: str) -> bool:
        if ip in self._local_ips:
            return True
        return ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31.", "fe80:"))

    def clear(self) -> None:
        self.links.clear()
        self._edges.clear()
        self._node_stats.clear()
        self._positions.clear()
        self.update()

    def mouseMoveEvent(self, event) -> None:
        pos = event.position()
        for ip, (nx, ny) in self._positions.items():
            if math.hypot(pos.x() - nx, pos.y() - ny) <= 14:
                info = self._node_stats.get(ip, {})
                role = "Local endpoint" if info.get("local") else "Remote endpoint"
                status = "SUSPICIOUS ACTIVITY OBSERVED" if info.get("suspicious") else "Observed normal"
                tip = (
                    f"{ip} ({role})\n"
                    f"Flows: {info.get('flows', 0)} · Volume: {format_bytes(info.get('bytes', 0))}\n"
                    f"Status: {status}"
                )
                QToolTip.showText(event.globalPosition().toPoint(), tip, self)
                break
        super().mouseMoveEvent(event)

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), QColor(PALETTE["bg_secondary"]))
        painter.setPen(QPen(QColor(PALETTE["border"]), 1))
        painter.drawRoundedRect(self.rect().adjusted(0, 0, -1, -1), 6, 6)

        painter.setFont(QFont("Inter", 8, QFont.Weight.DemiBold))
        x_cur = 14
        for label, color in (
            ("Local Endpoint", PALETTE["accent"]),
            ("Remote Endpoint", PALETTE["info"]),
            ("Suspicious", PALETTE["danger"]),
        ):
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(color))
            painter.drawEllipse(x_cur, 12, 8, 8)
            painter.setPen(QColor(PALETTE["text_secondary"]))
            painter.drawText(x_cur + 12, 19, label)
            x_cur += 20 + len(label) * 6

        if not self._edges:
            painter.setPen(QColor(PALETTE["text_muted"]))
            painter.setFont(QFont("Inter", 9))
            painter.drawText(14, 52, "No observed endpoint communications yet · start live flow analysis to map real peers.")
            painter.end()
            return

        ranked_edges = sorted(
            self._edges.values(),
            key=lambda e: (e["suspicious"], e["bytes"], e["count"]),
            reverse=True,
        )[: self.MAX_EDGES]

        node_ips: list[str] = []
        for edge in ranked_edges:
            for ip in (edge["src"], edge["dst"]):
                if ip not in node_ips:
                    node_ips.append(ip)
                if len(node_ips) >= self.MAX_NODES:
                    break
            if len(node_ips) >= self.MAX_NODES:
                break

        local_nodes = [ip for ip in node_ips if self._node_stats.get(ip, {}).get("local")]
        remote_nodes = [ip for ip in node_ips if ip not in local_nodes]

        w, h = self.width(), self.height()
        cx, cy = w // 2, max(125, h // 2 + 8)
        positions: dict[str, tuple[int, int]] = {}

        if local_nodes and remote_nodes:
            # Bipartite / dual-ring layout: local cluster left/inner, remote cluster right/outer
            for i, ip in enumerate(local_nodes):
                y = int(52 + (h - 86) * (i + 0.5) / max(1, len(local_nodes)))
                x = int(max(80, w * 0.24 + (i % 2) * 28))
                positions[ip] = (x, y)
            for i, ip in enumerate(remote_nodes):
                y = int(52 + (h - 86) * (i + 0.5) / max(1, len(remote_nodes)))
                x = int(min(w - 85, w * 0.76 - (i % 2) * 28))
                positions[ip] = (x, y)
        else:
            rx, ry = max(85, w * 0.36), max(65, h * 0.34)
            for i, ip in enumerate(node_ips):
                angle = -1.5708 + (6.28318 * i / max(1, len(node_ips)))
                positions[ip] = (int(cx + rx * math.cos(angle)), int(cy + ry * math.sin(angle)))
        self._positions = positions

        max_edge_bytes = max((e["bytes"] for e in ranked_edges), default=1)
        proto_colors = {
            "TCP": PALETTE["accent"],
            "UDP": PALETTE["info"],
            "ICMP": PALETTE["warning"],
        }

        for edge in ranked_edges:
            s, d = edge["src"], edge["dst"]
            if s not in positions or d not in positions or s == d:
                continue
            x1, y1 = positions[s]
            x2, y2 = positions[d]
            thickness = 1.1 + 3.2 * (math.log10(edge["bytes"] + 1) / max(1.0, math.log10(max_edge_bytes + 1)))
            color = PALETTE["danger"] if edge["suspicious"] else proto_colors.get(edge["protocol"], PALETTE["text_muted"])
            qcol = QColor(color)
            qcol.setAlpha(210 if edge["suspicious"] else 160)
            painter.setPen(QPen(qcol, thickness))
            painter.drawLine(x1, y1, x2, y2)

            # Directional arrowhead
            angle = math.atan2(y2 - y1, x2 - x1)
            ax = x2 - 12 * math.cos(angle)
            ay = y2 - 12 * math.sin(angle)
            arrow = QPolygonF([
                QPointF(ax, ay),
                QPointF(ax - 7 * math.cos(angle - 0.4), ay - 7 * math.sin(angle - 0.4)),
                QPointF(ax - 7 * math.cos(angle + 0.4), ay - 7 * math.sin(angle + 0.4)),
            ])
            painter.setBrush(qcol)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawPolygon(arrow)

        painter.setFont(QFont("Inter", 7.5))
        for ip, (x, y) in positions.items():
            info = self._node_stats.get(ip, {})
            is_susp = bool(info.get("suspicious"))
            is_local = bool(info.get("local"))
            fill = PALETTE["danger"] if is_susp else (PALETTE["accent"] if is_local else PALETTE["info"])
            if is_susp:
                painter.setPen(QPen(QColor(PALETTE["danger"]), 2))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawEllipse(x - 10, y - 10, 20, 20)
            painter.setPen(QPen(QColor(PALETTE["bg"]), 1.5))
            painter.setBrush(QColor(fill))
            painter.drawEllipse(x - 7, y - 7, 14, 14)

            painter.setPen(QColor(PALETTE["text"]))
            label = ip if len(ip) <= 20 else ip[:17] + "..."
            painter.drawText(x - 65, y + 11, 130, 16, Qt.AlignmentFlag.AlignHCenter, label)

        painter.setPen(QColor(PALETTE["text_muted"]))
        painter.setFont(QFont("Inter", 7.5))
        painter.drawText(self.width() - 190, 19, f"Showing {len(positions)}/{self.MAX_NODES} nodes · {len(ranked_edges)}/{self.MAX_EDGES} links")
        painter.end()


class ProtocolDistributionPanel(QFrame):
    """Compact analytical panel showing TCP, UDP, ICMP, and Other packet/byte/flow share."""

    def __init__(self):
        super().__init__()
        self.setObjectName("panel")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(8)
        header = QLabel("Protocol Distribution")
        header.setObjectName("sectionTitle")
        layout.addWidget(header)

        self._rows: dict[str, dict[str, Any]] = {}
        specs = (
            ("TCP", PALETTE["accent"]),
            ("UDP", PALETTE["info"]),
            ("ICMP", PALETTE["warning"]),
            ("OTHER", PALETTE["text_secondary"]),
        )
        for key, color in specs:
            box = QFrame()
            box.setObjectName("subpanel")
            box_lay = QVBoxLayout(box)
            box_lay.setContentsMargins(9, 7, 9, 7)
            box_lay.setSpacing(4)
            top = QHBoxLayout()
            name_lbl = QLabel("Other" if key == "OTHER" else key)
            name_lbl.setStyleSheet(f"color:{color}; font-weight:700; font-size:8.5pt;")
            pct_lbl = QLabel("0.0%")
            pct_lbl.setStyleSheet(f"color:{PALETTE['text']}; font-weight:600; font-size:8.5pt;")
            top.addWidget(name_lbl)
            top.addStretch(1)
            top.addWidget(pct_lbl)
            box_lay.addLayout(top)

            bar = QProgressBar()
            bar.setRange(0, 1000)
            bar.setValue(0)
            bar.setTextVisible(False)
            bar.setFixedHeight(5)
            bar.setStyleSheet(
                f"QProgressBar {{ background:{PALETTE['bg']}; border:0; border-radius:2px; }}"
                f"QProgressBar::chunk {{ background:{color}; border-radius:2px; }}"
            )
            box_lay.addWidget(bar)

            detail_lbl = QLabel("0 pkts · 0 B · 0 flows")
            detail_lbl.setStyleSheet(f"color:{PALETTE['text_muted']}; font-size:7.5pt;")
            box_lay.addWidget(detail_lbl)
            layout.addWidget(box)
            self._rows[key] = {"pct": pct_lbl, "bar": bar, "detail": detail_lbl}
        layout.addStretch(1)

    def update_distribution(
        self,
        protocols: dict[str, int],
        protocol_bytes: dict[str, int],
        flow_protocols: dict[str, int],
    ) -> None:
        buckets = {k: {"pkts": 0, "bytes": 0, "flows": 0} for k in ("TCP", "UDP", "ICMP", "OTHER")}
        for proto, count in (protocols or {}).items():
            key = proto if proto in ("TCP", "UDP", "ICMP") else ("ICMP" if proto == "ICMPv6" else "OTHER")
            buckets[key]["pkts"] += int(count)
        for proto, bcount in (protocol_bytes or {}).items():
            key = proto if proto in ("TCP", "UDP", "ICMP") else ("ICMP" if proto == "ICMPv6" else "OTHER")
            buckets[key]["bytes"] += int(bcount)
        for proto, fcount in (flow_protocols or {}).items():
            key = proto if proto in ("TCP", "UDP", "ICMP") else ("ICMP" if proto == "ICMPv6" else "OTHER")
            buckets[key]["flows"] += int(fcount)

        total_pkts = max(1, sum(v["pkts"] for v in buckets.values()))
        has_pkts = sum(v["pkts"] for v in buckets.values()) > 0
        for key, widgets in self._rows.items():
            item = buckets[key]
            pct = (100.0 * item["pkts"] / total_pkts) if has_pkts else 0.0
            widgets["pct"].setText(f"{pct:.1f}%")
            widgets["bar"].setValue(int(pct * 10))
            widgets["detail"].setText(
                f"{item['pkts']:,} pkts · {format_bytes(item['bytes'])} · {item['flows']:,} flows"
            )
