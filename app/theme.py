"""Enterprise visual theme tokens, stylesheet, and formatting helpers for Sentinel V1.2.7."""
from __future__ import annotations

PALETTE = {
    "bg": "#111318",
    "bg_secondary": "#181C24",
    "panel": "#20242E",
    "panel_alt": "#1B1F28",
    "border": "#353B48",
    "border_subtle": "#2A303B",
    "text": "#F1F3F7",
    "text_secondary": "#A4ACBA",
    "text_muted": "#7E899A",
    "muted": "#7E899A",
    "accent": "#39C9A4",
    "accent_dark": "#153D36",
    "success": "#36C98F",
    "warning": "#F2C75C",
    "danger": "#EF6262",
    "info": "#62A9E8",
}

APP_STYLESHEET = f"""
QMainWindow, QWidget {{
    background-color: {PALETTE['bg']};
    color: {PALETTE['text']};
    font-family: 'Inter', 'Segoe UI', sans-serif;
    font-size: 9pt;
}}
QLabel {{
    background: transparent;
}}
QScrollArea {{
    background: transparent;
    border: none;
}}
QScrollBar:vertical {{
    background: {PALETTE['bg_secondary']};
    width: 8px;
    margin: 0;
}}
QScrollBar::handle:vertical {{
    background: {PALETTE['border']};
    border-radius: 4px;
    min-height: 24px;
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0;
}}
QScrollBar:horizontal {{
    background: {PALETTE['bg_secondary']};
    height: 8px;
    margin: 0;
}}
QScrollBar::handle:horizontal {{
    background: {PALETTE['border']};
    border-radius: 4px;
    min-width: 24px;
}}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    width: 0;
}}
QFrame#sidebar {{
    background-color: {PALETTE['bg_secondary']};
    border-right: 1px solid {PALETTE['border']};
}}
QFrame#topbar {{
    background-color: {PALETTE['bg_secondary']};
    border-bottom: 1px solid {PALETTE['border']};
}}
QFrame#card, QFrame#panel {{
    background-color: {PALETTE['panel']};
    border: 1px solid {PALETTE['border']};
    border-radius: 6px;
}}
QFrame#subpanel {{
    background-color: {PALETTE['panel_alt']};
    border: 1px solid {PALETTE['border_subtle']};
    border-radius: 5px;
}}
QLabel#brand {{
    color: {PALETTE['accent']};
    font-size: 14pt;
    font-weight: 700;
    letter-spacing: 0.8px;
}}
QLabel#pageTitle {{
    font-size: 16pt;
    font-weight: 600;
    color: {PALETTE['text']};
}}
QLabel#sectionTitle {{
    font-size: 11pt;
    font-weight: 600;
    color: {PALETTE['text']};
}}
QLabel#muted {{
    color: {PALETTE['text_muted']};
}}
QLabel#secondary {{
    color: {PALETTE['text_secondary']};
}}
QPushButton {{
    background-color: {PALETTE['panel']};
    color: {PALETTE['text']};
    border: 1px solid {PALETTE['border']};
    border-radius: 4px;
    padding: 6px 11px;
    font-weight: 500;
}}
QPushButton:hover {{
    background-color: #272C38;
    border-color: #495264;
}}
QPushButton:disabled {{
    color: {PALETTE['text_muted']};
    background-color: {PALETTE['bg_secondary']};
    border-color: {PALETTE['border_subtle']};
}}
QPushButton#navPage {{
    background: transparent;
    border: 1px solid transparent;
    border-radius: 4px;
    padding: 7px 10px;
    text-align: left;
    color: {PALETTE['text_secondary']};
    font-size: 9pt;
}}
QPushButton#navPage:hover {{
    background-color: {PALETTE['panel']};
    color: {PALETTE['text']};
}}
QPushButton#active {{
    background-color: {PALETTE['accent_dark']};
    border: 1px solid {PALETTE['accent']};
    border-radius: 4px;
    padding: 7px 10px;
    text-align: left;
    color: {PALETTE['accent']};
    font-weight: 600;
}}
QPushButton#action {{
    background-color: {PALETTE['accent']};
    color: #0D1412;
    border: 1px solid {PALETTE['accent']};
    font-weight: 600;
}}
QPushButton#action:hover {{
    background-color: #49D6B2;
}}
QPushButton#action:disabled {{
    background-color: {PALETTE['accent_dark']};
    color: {PALETTE['text_muted']};
    border-color: {PALETTE['border']};
}}
QPushButton#dangerBtn {{
    background-color: #2E1B1F;
    color: {PALETTE['danger']};
    border: 1px solid #593137;
}}
QPushButton#dangerBtn:hover {{
    background-color: #3C2227;
}}
QPushButton#chip, QPushButton#chipActive {{
    padding: 4px 9px;
    font-size: 8.5pt;
    border-radius: 4px;
}}
QPushButton#chipActive {{
    background-color: {PALETTE['accent_dark']};
    border: 1px solid {PALETTE['accent']};
    color: {PALETTE['accent']};
    font-weight: 600;
}}
QToolButton#navGroup {{
    color: {PALETTE['text_muted']};
    font-size: 7.5pt;
    font-weight: 700;
    letter-spacing: 0.9px;
    padding: 8px 4px 3px;
    border: 0;
    background: transparent;
}}
QToolButton#navGroup:hover {{
    color: {PALETTE['text_secondary']};
}}
QComboBox, QSpinBox, QLineEdit, QTextEdit {{
    background-color: {PALETTE['bg_secondary']};
    color: {PALETTE['text']};
    border: 1px solid {PALETTE['border']};
    border-radius: 4px;
    padding: 5px 8px;
}}
QComboBox:focus, QSpinBox:focus, QLineEdit:focus, QTextEdit:focus {{
    border-color: {PALETTE['accent']};
}}
QComboBox QAbstractItemView {{
    background-color: {PALETTE['panel']};
    color: {PALETTE['text']};
    border: 1px solid {PALETTE['border']};
    selection-background-color: {PALETTE['accent_dark']};
}}
QCheckBox {{
    spacing: 7px;
    color: {PALETTE['text_secondary']};
}}
QTableWidget {{
    background-color: {PALETTE['bg_secondary']};
    alternate-background-color: {PALETTE['panel_alt']};
    color: {PALETTE['text']};
    gridline-color: {PALETTE['border_subtle']};
    border: 1px solid {PALETTE['border']};
    border-radius: 4px;
    selection-background-color: {PALETTE['accent_dark']};
    selection-color: {PALETTE['text']};
}}
QHeaderView::section {{
    background-color: {PALETTE['panel']};
    color: {PALETTE['text_secondary']};
    padding: 6px 8px;
    border: 0;
    border-bottom: 1px solid {PALETTE['border']};
    border-right: 1px solid {PALETTE['border_subtle']};
    font-weight: 600;
    font-size: 8.5pt;
}}
QTabWidget::pane {{
    border: 1px solid {PALETTE['border']};
    background-color: {PALETTE['panel_alt']};
    border-radius: 4px;
}}
QTabBar::tab {{
    background-color: {PALETTE['bg_secondary']};
    color: {PALETTE['text_secondary']};
    border: 1px solid {PALETTE['border']};
    border-bottom: none;
    padding: 7px 14px;
    margin-right: 2px;
    border-top-left-radius: 4px;
    border-top-right-radius: 4px;
}}
QTabBar::tab:selected {{
    background-color: {PALETTE['panel']};
    color: {PALETTE['accent']};
    font-weight: 600;
}}
"""


def format_bytes(num_bytes: float) -> str:
    value = max(0.0, float(num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value):,} B"
        value /= 1024.0
    return f"{value:.1f} TB"


def format_bps(bytes_per_sec: float) -> str:
    value = max(0.0, float(bytes_per_sec))
    for unit in ("B/s", "KB/s", "MB/s", "GB/s"):
        if value < 1024.0 or unit == "GB/s":
            return f"{value:.1f} {unit}" if unit != "B/s" else f"{value:.0f} B/s"
        value /= 1024.0
    return f"{value:.1f} GB/s"


def format_duration(seconds: float) -> str:
    sec = max(0.0, float(seconds))
    if sec < 1.0:
        return f"{sec * 1000:.0f} ms"
    if sec < 60.0:
        return f"{sec:.2f} s"
    minutes, rem = divmod(int(sec), 60)
    return f"{minutes}m {rem}s"
