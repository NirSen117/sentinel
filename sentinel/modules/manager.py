"""Built-in module registry and trusted local plugin discovery."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

from sentinel.modules.base import SentinelModule
from sentinel.modules.endpoint import EndpointTelemetryModule
from sentinel.modules.nids import NIDSModule


class ModuleManager:
    def __init__(self, plugins_dir: Path) -> None:
        self.plugins_dir = plugins_dir
        self.modules: dict[str, SentinelModule] = {
            "nids": NIDSModule(),
            "endpoint_telemetry": EndpointTelemetryModule(),
        }
        self.plugin_errors: list[str] = []
        self._discover_plugins()

    def _discover_plugins(self) -> None:
        if not self.plugins_dir.exists():
            return
        for manifest_path in self.plugins_dir.glob("*/plugin.json"):
            try:
                metadata = json.loads(manifest_path.read_text(encoding="utf-8"))
                module_id = str(metadata["module_id"])
                entrypoint = str(metadata["entrypoint"])
                module_name, class_name = entrypoint.split(":", 1)
                plugin_root = manifest_path.parent.resolve()
                source = (plugin_root / (module_name.replace(".", "/") + ".py")).resolve()
                if plugin_root not in source.parents or not source.is_file():
                    raise ValueError("entrypoint must resolve to a .py file inside the plugin directory")
                spec = importlib.util.spec_from_file_location(f"sentinel_plugin_{module_id}", source)
                if spec is None or spec.loader is None:
                    raise ImportError("could not create plugin import spec")
                imported = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(imported)
                plugin_class = getattr(imported, class_name)
                instance = plugin_class()
                if getattr(instance, "module_id", None) != module_id:
                    raise ValueError("plugin class module_id does not match plugin.json")
                if module_id in self.modules:
                    raise ValueError(f"module id already registered: {module_id}")
                self.modules[module_id] = instance
            except Exception as exc:
                self.plugin_errors.append(f"{manifest_path.parent.name}: {exc}")

    def get(self, module_id: str) -> SentinelModule | None:
        return self.modules.get(module_id)

    def descriptions(self) -> list[dict[str, Any]]:
        return [
            {
                "module_id": key,
                "display_name": getattr(module, "display_name", key),
                "description": getattr(module, "description", "Installed extension module"),
                "input_type": getattr(module, "input_type", "custom"),
            }
            for key, module in self.modules.items()
        ]
