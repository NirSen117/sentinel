"""Cross-platform user-space host telemetry, process/connection guard, and file artifact scanner."""
from __future__ import annotations
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import platform
import socket
import time
from pathlib import Path
from typing import Any

import pandas as pd
import psutil

from src.app_paths import ensure_runtime_dirs, get_state_dir
from src.event_store import save_events
from src.policy_config import load_config, load_ioc_hashes, save_config

# Standard harmless EICAR test string (68 bytes) for validating antivirus detection pipelines safely.
_EICAR_PREFIX = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

_HIGH_RISK_PORTS = {
    1337: "Common backdoor/elite port (1337)",
    4444: "Common reverse-shell / Metasploit default port (4444)",
    5555: "Suspicious remote debug / reverse shell port (5555)",
    6667: "IRC / legacy botnet C2 port (6667)",
    31337: "Back Orifice / legacy backdoor port (31337)",
}

_SUSPICIOUS_CMD_PATTERNS = (
    ("powershell -enc", "Encoded PowerShell command execution"),
    ("powershell.exe -enc", "Encoded PowerShell command execution"),
    ("-encodedcommand", "Encoded PowerShell command execution"),
    ("certutil -urlcache", "Living-off-the-land file download via certutil"),
    ("mshta http", "Remote HTA execution via mshta"),
    ("bash -i >& /dev/tcp", "Interactive Bash reverse shell"),
    ("/dev/tcp/", "Shell TCP redirection"),
    ("nc -e ", "Netcat reverse shell execution"),
    ("ncat -e ", "Ncat reverse shell execution"),
    ("xmrig", "Potential unauthorized cryptominer binary"),
)

_TEMP_DIR_MARKERS = (
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\$recycle.bin\\",
)

_SCRIPT_OR_EXEC_EXTS = {
    ".exe", ".dll", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".hta", ".msi", ".sh", ".elf", ".bin", ".py", ".jar",
}


def collect_system_summary() -> dict[str, Any]:
    cfg = load_config()
    vm = psutil.virtual_memory()
    boot_ts = psutil.boot_time()
    uptime_s = max(0, int(time.time() - boot_ts))
    hours, rem = divmod(uptime_s, 3600)
    minutes, _ = divmod(rem, 60)
    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "profile": cfg.get("profile", "desktop"),
        "realtime_protection": bool(cfg.get("realtime_protection", True)),
        "cpu_percent": float(psutil.cpu_percent(interval=0.1)),
        "memory_percent": float(vm.percent),
        "memory_total_gb": round(vm.total / (1024**3), 2),
        "uptime": f"{hours}h {minutes}m",
        "state_dir": str(get_state_dir()),
        "last_host_scan_utc": cfg.get("last_host_scan_utc"),
    }


def _safe_sha256(path: Path, max_bytes: int = 32 * 1024 * 1024) -> str | None:
    try:
        if not path.is_file() or path.stat().st_size > max_bytes:
            return None
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def scan_running_processes(limit: int = 400) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    ioc_hashes = load_ioc_hashes()

    for idx, proc in enumerate(
        psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username", "memory_percent", "status"])
    ):
        if idx >= limit:
            break
        try:
            info = proc.info
            pid = int(info.get("pid") or 0)
            name = str(info.get("name") or "")
            exe = str(info.get("exe") or "")
            cmdline_list = info.get("cmdline") or []
            cmdline = " ".join(str(x) for x in cmdline_list) if isinstance(cmdline_list, (list, tuple)) else str(cmdline_list)
            user = str(info.get("username") or "")
            mem_pct = round(float(info.get("memory_percent") or 0.0), 2)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

        reasons: list[str] = []
        severity = "clean"

        exe_lower = exe.lower()
        cmd_lower = cmdline.lower()

        if "(deleted)" in exe_lower:
            reasons.append("Process running from deleted binary on disk")
            severity = "high"

        if any(marker in exe_lower for marker in _TEMP_DIR_MARKERS):
            reasons.append(f"Executable running from temporary directory ({exe})")
            severity = "medium" if severity == "clean" else severity

        for pattern, desc in _SUSPICIOUS_CMD_PATTERNS:
            if pattern in cmd_lower:
                reasons.append(desc)
                severity = "high"

        if exe and ioc_hashes:
            digest = _safe_sha256(Path(exe))
            if digest and digest in ioc_hashes:
                reasons.append(f"Matched IOC SHA-256 blocklist ({ioc_hashes[digest]})")
                severity = "high"

        row = {
            "pid": pid,
            "name": name,
            "user": user,
            "memory_pct": mem_pct,
            "severity": severity,
            "exe": exe[:180],
            "cmdline": cmdline[:200],
            "reason": "; ".join(reasons) if reasons else "Normal",
        }
        rows.append(row)
        if severity != "clean":
            findings.append(row)

    return {
        "scanned_processes": len(rows),
        "flagged_count": len(findings),
        "findings": findings,
        "processes": rows,
    }


def scan_network_connections(limit: int = 500) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    pid_names: dict[int, str] = {}
    remote_fanout: Counter[int] = Counter()

    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return {
            "scanned_connections": 0,
            "flagged_count": 0,
            "findings": [],
            "connections": [],
            "note": "Elevated permissions required on this host to inspect all socket PIDs.",
        }

    for c in conns[:limit]:
        pid = int(c.pid or 0)
        if pid and pid not in pid_names:
            try:
                pid_names[pid] = psutil.Process(pid).name()
            except Exception:
                pid_names[pid] = "unknown"
        laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
        raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
        lport = int(c.laddr.port) if c.laddr else 0
        rport = int(c.raddr.port) if c.raddr else 0

        if c.raddr and c.raddr.ip not in ("127.0.0.1", "::1"):
            if pid:
                remote_fanout[pid] += 1

        reasons: list[str] = []
        severity = "clean"
        if lport in _HIGH_RISK_PORTS:
            reasons.append(_HIGH_RISK_PORTS[lport])
            severity = "high"
        if rport in _HIGH_RISK_PORTS:
            reasons.append(_HIGH_RISK_PORTS[rport])
            severity = "high"

        row = {
            "pid": pid,
            "process": pid_names.get(pid, "system" if pid == 0 else "unknown"),
            "status": str(c.status),
            "local_addr": laddr,
            "remote_addr": raddr,
            "severity": severity,
            "reason": "; ".join(reasons) if reasons else "Normal",
        }
        rows.append(row)
        if severity != "clean":
            findings.append(row)

    for pid, count in remote_fanout.items():
        if count >= 40:
            findings.append(
                {
                    "pid": pid,
                    "process": pid_names.get(pid, "unknown"),
                    "status": "HIGH_FANOUT",
                    "local_addr": "",
                    "remote_addr": f"{count} remote sockets",
                    "severity": "medium",
                    "reason": f"High outbound socket count ({count} active remote connections)",
                }
            )

    return {
        "scanned_connections": len(rows),
        "flagged_count": len(findings),
        "findings": findings,
        "connections": rows,
    }


def _append_host_history(summary: dict[str, Any]) -> None:
    dirs = ensure_runtime_dirs()
    hp = dirs["logs"] / "host_scans.jsonl"
    with hp.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(summary, default=str) + "\n")


def read_host_scan_history(limit: int = 50) -> list[dict[str, Any]]:
    hp = get_state_dir() / "logs" / "host_scans.jsonl"
    if not hp.exists():
        return []
    lines = hp.read_text(encoding="utf-8").splitlines()
    out: list[dict[str, Any]] = []
    for raw in reversed(lines[-limit:]):
        if raw.strip():
            try:
                out.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
    return out


def scan_host_telemetry(persist_alerts: bool = True) -> dict[str, Any]:
    proc_res = scan_running_processes()
    net_res = scan_network_connections()
    now_iso = datetime.now(timezone.utc).isoformat()
    all_findings = proc_res["findings"] + net_res["findings"]

    if persist_alerts and all_findings:
        rows = []
        records = []
        for f in all_findings:
            sev = str(f.get("severity", "medium")).lower()
            conf = 0.92 if sev == "high" else 0.72
            rows.append(
                {
                    "prediction": 1,
                    "prediction_label": f"HOST_{sev.upper()}_RISK",
                    "confidence": conf,
                }
            )
            records.append(f)
        save_events("HOST_GUARD", pd.DataFrame(rows), socket.gethostname(), pd.DataFrame(records))

    summary = {
        "scanned_utc": now_iso,
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "scanned_processes": proc_res["scanned_processes"],
        "scanned_connections": net_res["scanned_connections"],
        "flagged_processes": proc_res["flagged_count"],
        "flagged_connections": net_res["flagged_count"],
        "total_findings": len(all_findings),
        "findings": all_findings,
    }
    _append_host_history({k: v for k, v in summary.items() if k != "findings"})
    save_config({"last_host_scan_utc": now_iso})
    return {
        **summary,
        "processes": proc_res["processes"],
        "connections": net_res["connections"],
        "network_note": net_res.get("note"),
    }


def inspect_generic_file(file_path: str | Path) -> dict[str, Any]:
    """Static heuristic + hash/IOC inspection for arbitrary host files (non-CSV)."""
    p = Path(file_path)
    if not p.is_file():
        raise FileNotFoundError(f"File not found: {p}")
    size_bytes = p.stat().st_size
    h = hashlib.sha256()
    head = b""
    sample = b""
    with p.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            if not head:
                head = chunk[:256]
                sample = chunk[:65536]
            h.update(chunk)
    sha256 = h.hexdigest()
    entropy = round(_shannon_entropy(sample), 3)
    ext = p.suffix.lower()
    ioc_hashes = load_ioc_hashes()

    reasons: list[str] = []
    verdict = "CLEAN"
    confidence = 0.95

    if _EICAR_PREFIX in head:
        reasons.append("EICAR Standard Antivirus Test Signature detected")
        verdict = "THREAT_EICAR_TEST"
        confidence = 1.0
    if sha256 in ioc_hashes:
        reasons.append(f"Matched IOC SHA-256 blocklist: {ioc_hashes[sha256]}")
        verdict = "THREAT_IOC_HASH"
        confidence = 1.0
    if verdict == "CLEAN" and ext in _SCRIPT_OR_EXEC_EXTS and entropy >= 7.25 and size_bytes >= 4096:
        reasons.append(f"High Shannon entropy ({entropy}) in executable/script file (packed or obfuscated)")
        verdict = "SUSPICIOUS_PACKED"
        confidence = 0.72

    return {
        "scanned_utc": datetime.now(timezone.utc).isoformat(),
        "file": p.name,
        "path": str(p.resolve()),
        "size_bytes": size_bytes,
        "sha256": sha256,
        "entropy": entropy,
        "module": "FILE_GUARD",
        "verdict": verdict,
        "flagged": verdict != "CLEAN",
        "confidence": confidence,
        "reasons": reasons,
    }
