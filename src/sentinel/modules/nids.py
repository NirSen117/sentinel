"""Network intrusion detection module."""
from __future__ import annotations

from sentinel.modules.base import ModuleContext


class NIDSModule:
    module_id = "nids"
    display_name = "Network Intrusion Detection"
    description = "Aggregates live packets into bidirectional flows and applies the configured network model."
    input_type = "network_flow"

    def __init__(self) -> None:
        self.context: ModuleContext | None = None
        self.enabled = True
        self.model_status = "No compatible model loaded; live traffic will be observed without classification."

    def start(self, context: ModuleContext) -> None:
        self.context = context
        adapter = context.model_adapters.get(self.module_id)
        self.model_status = f"Model ready: {adapter.model_name}" if adapter else self.model_status

    def on_packet(self, packet: object) -> None:
        return

    def on_flow(self, flow: object) -> None:
        if not self.enabled or self.context is None:
            return
        adapter = self.context.model_adapters.get(self.module_id)
        if adapter is None:
            self.context.emit({"type": "flow", "flow": flow})
            return
        prediction = adapter.predict(flow.features)
        self.context.emit({"type": "flow", "flow": flow, "prediction": prediction})
        if prediction.is_alert:
            self.context.emit({"type": "alert", "module_id": self.module_id, "flow": flow,
                               "prediction": prediction})

    def stop(self) -> None:
        self.context = None
