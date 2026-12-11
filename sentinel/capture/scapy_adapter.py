"""Scapy packet-capture worker."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable

from sentinel.capture.packet import PacketView, from_scapy


class ScapyCaptureWorker:
    def __init__(
        self,
        interface: str | None,
        on_packet: Callable[[PacketView], None],
        on_error: Callable[[str], None],
        on_stopped: Callable[[], None] | None = None,
        on_started: Callable[[], None] | None = None,
    ) -> None:
        self.interface = interface or None
        self.on_packet = on_packet
        self.on_error = on_error
        self.on_stopped = on_stopped
        self.on_started = on_started
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @staticmethod
    def interfaces() -> list[str]:
        try:
            from scapy.all import get_if_list
            return [str(item) for item in get_if_list()]
        except Exception:
            return []

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="sentinel-packet-capture", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            from scapy.all import sniff
            started = False
            while not self._stop.is_set():
                sniff(
                    iface=self.interface,
                    prn=self._handle_packet,
                    store=False,
                    timeout=1,
                )
                if not started:
                    started = True
                    if self.on_started:
                        self.on_started()
        except PermissionError:
            self.on_error("Packet capture permission denied. Run as Administrator on Windows or grant CAP_NET_RAW on Linux.")
        except OSError as exc:
            self.on_error(f"Packet capture failed: {exc}")
        except Exception as exc:
            self.on_error(f"Packet capture could not start: {exc}")
        finally:
            if self.on_stopped:
                self.on_stopped()

    def _handle_packet(self, packet: object) -> None:
        if self._stop.is_set():
            return
        try:
            view = from_scapy(packet)
            if view is not None:
                self.on_packet(view)
        except Exception as exc:
            self.on_error(f"Packet normalization error: {exc}")

    def stop(self, timeout: float = 3.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=timeout)

    @property
    def is_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())
