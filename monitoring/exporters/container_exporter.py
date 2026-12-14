#!/usr/bin/env python3
"""Fallback container metrics exporter when cAdvisor cannot read Docker layers.

Exposes the four container_* metric names used by the jury dashboards with
compose project/service labels, read from host cgroup v2, /proc and Docker
container config files. Emits nothing when cAdvisor already provides them.
"""

from __future__ import annotations

import json
import re
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CONTAINERS_DIR = Path("/host/docker/containers")
CGROUP_DIR = Path("/host/cgroup/system.slice")
PROC_DIR = Path("/host/proc")
CADVISOR_URL = "http://cadvisor:8080/metrics"
COMPOSE_RE = re.compile(r"^hk2026-.+")
FRACTION_RE = re.compile(r"(\.\d{6})\d+")


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _labels(project: str, service: str, name: str, extra: str = "") -> str:
    parts = [
        f'container_label_com_docker_compose_project="{_escape(project)}"',
        f'service="{_escape(service)}"',
        f'name="{_escape(name)}"',
    ]
    if extra:
        parts.append(extra)
    return "{" + ",".join(parts) + "}"


def _cad_has_metrics() -> bool:
    try:
        with urllib.request.urlopen(CADVISOR_URL, timeout=1) as response:
            text = response.read().decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return False
    return any(
        line.startswith("container_cpu_usage_seconds_total{") and 'service="' in line
        for line in text.splitlines()
    )


def _parse_started(value: str) -> float:
    cleaned = FRACTION_RE.sub(r"\1", value.replace("Z", "+00:00"))
    try:
        return datetime.fromisoformat(cleaned).timestamp()
    except ValueError:
        return 0.0


def _containers():
    try:
        entries = sorted(CONTAINERS_DIR.iterdir())
    except OSError:
        return
    for entry in entries:
        try:
            data = json.loads((entry / "config.v2.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        config = data.get("Config") or {}
        labels = config.get("Labels") or {}
        project = str(labels.get("com.docker.compose.project", ""))
        service = str(labels.get("com.docker.compose.service", ""))
        state = data.get("State") or {}
        if not state.get("Running") or not COMPOSE_RE.match(project) or not service:
            continue
        yield {
            "id": entry.name,
            "name": str(data.get("Name", "")).lstrip("/"),
            "project": project,
            "service": service,
            "started": _parse_started(str(state.get("StartedAt", ""))),
            "pid": int(state.get("Pid") or 0),
        }


def _cpu_seconds(container_id: str) -> float | None:
    try:
        text = (CGROUP_DIR / f"docker-{container_id}.scope" / "cpu.stat").read_text()
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("usage_usec "):
            return int(line.split()[1]) / 1_000_000.0
    return None


def _memory_working_set(container_id: str) -> int | None:
    scope = CGROUP_DIR / f"docker-{container_id}.scope"
    try:
        current = int((scope / "memory.current").read_text().strip())
        stats = (scope / "memory.stat").read_text()
    except (OSError, ValueError):
        return None
    inactive_file = 0
    for line in stats.splitlines():
        if line.startswith("inactive_file "):
            inactive_file = int(line.split()[1])
            break
    return max(0, current - inactive_file)


def _network_receive(pid: int) -> list[tuple[str, int]]:
    if pid <= 0:
        return []
    try:
        text = (PROC_DIR / str(pid) / "net" / "dev").read_text()
    except OSError:
        return []
    out: list[tuple[str, int]] = []
    for line in text.splitlines()[2:]:
        if ":" not in line:
            continue
        iface, rest = line.split(":", 1)
        iface = iface.strip()
        fields = rest.split()
        if not iface or iface == "lo" or len(fields) < 1:
            continue
        try:
            out.append((iface, int(fields[0])))
        except ValueError:
            continue
    return out


def render() -> str:
    if _cad_has_metrics():
        return "# cAdvisor already exposes container metrics\n"
    lines = [
        "# HELP container_cpu_usage_seconds_total Fallback container CPU usage.",
        "# TYPE container_cpu_usage_seconds_total counter",
        "# HELP container_memory_working_set_bytes Fallback container working set.",
        "# TYPE container_memory_working_set_bytes gauge",
        "# HELP container_start_time_seconds Fallback container start time.",
        "# TYPE container_start_time_seconds gauge",
        "# HELP container_network_receive_bytes_total Fallback container network receive.",
        "# TYPE container_network_receive_bytes_total counter",
    ]
    for item in _containers():
        base_labels = _labels(item["project"], item["service"], item["name"])
        cpu = _cpu_seconds(item["id"])
        if cpu is not None:
            lines.append(f"container_cpu_usage_seconds_total{base_labels} {cpu:.6f}")
        memory = _memory_working_set(item["id"])
        if memory is not None:
            lines.append(f"container_memory_working_set_bytes{base_labels} {memory}")
        if item["started"]:
            lines.append(f"container_start_time_seconds{base_labels} {item['started']:.3f}")
        for iface, rx_bytes in _network_receive(item["pid"]):
            extra = f'interface="{_escape(iface)}"'
            labels = _labels(item["project"], item["service"], item["name"], extra)
            lines.append(f"container_network_receive_bytes_total{labels} {rx_bytes}")
    return "\n".join(lines) + "\n"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/metrics"):
            body = render().encode("utf-8")
            content_type = "text/plain; version=0.0.4; charset=utf-8"
        elif self.path.startswith("/health"):
            body = b"ok\n"
            content_type = "text/plain"
        else:
            body = b"not found\n"
            content_type = "text/plain"
        self.send_response(200 if self.path.startswith(("/metrics", "/health")) else 404)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        return


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 9101), Handler)
    server.serve_forever()
