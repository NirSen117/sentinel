"""Contract for built-in and user-installed modules."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(slots=True)
class ModuleContext:
    emit: Any
    model_adapters: dict[str, Any]
    config: dict[str, Any]


class SentinelModule(Protocol):
    module_id: str
    display_name: str
    description: str
    input_type: str

    def start(self, context: ModuleContext) -> None: ...
    def on_packet(self, packet: Any) -> None: ...
    def on_flow(self, flow: Any) -> None: ...
    def stop(self) -> None: ...
