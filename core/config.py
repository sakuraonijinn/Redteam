"""Configuration and the clearlist that bounds every scan."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG_PATH = ROOT / "config.json"


def load_config(path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Load config.json and compile the clearlist into ip_network objects."""
    p = Path(path or os.environ.get("REDTEAM_LAB_CONFIG", DEFAULT_CONFIG_PATH))
    data: dict[str, Any] = json.loads(p.read_text()) if p.exists() else {}
    data.setdefault("allowed_subnets", ["127.0.0.1/32"])
    data.setdefault("rate_limit_rps", 5.0)
    data.setdefault("connect_timeout", 1.0)
    data.setdefault("max_hosts_per_subnet", 64)
    data.setdefault("max_targets", 256)
    data.setdefault("max_rate_limit_rps", 50.0)
    data.setdefault("max_connect_timeout", 10.0)
    data.setdefault("ports", [22, 80, 443, 5037, 5554, 5555, 8080, 8765])
    data.setdefault("db_path", "data/lab.sqlite3")
    data.setdefault("grpc_address", "127.0.0.1:50051")

    networks = []
    for entry in data["allowed_subnets"]:
        networks.append(ipaddress.ip_network(str(entry), strict=False))
    data["networks"] = networks

    dbp = Path(data["db_path"])
    data["db_path"] = str(dbp if dbp.is_absolute() else ROOT / dbp)
    return data


def _host_of(target: str) -> str:
    """Strip an optional :port from a target, keeping IPv6 brackets intact."""
    target = target.strip()
    if target.startswith("["):
        return target[1 : target.find("]")]
    if target.count(":") == 1:
        return target.split(":", 1)[0]
    return target


def is_allowed(target: str, config: dict[str, Any]) -> bool:
    """Return True only when every resolved address is inside the clearlist."""
    host = _host_of(target)
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            addresses = [ipaddress.ip_address(a) for a in socket.gethostbyname_ex(host)[2]]
        except OSError:
            return False
    if not addresses:
        return False
    return all(any(addr in net for net in config["networks"]) for addr in addresses)


def expand_targets(
    targets: list[str], config: dict[str, Any]
) -> tuple[list[str], list[str]]:
    """Expand CIDR targets into host:port strings; return (targets, rejected).

    Hostnames are resolved only for clearlist checking; all emitted targets are
    IP literals so the scanner never re-resolves a name mid-run.
    """
    out: list[str] = []
    rejected: list[str] = []
    cap = int(config["max_hosts_per_subnet"])

    limit = int(config.get("max_targets", 256))
    for raw in targets:
        if len(out) >= limit:
            out.append(f"# truncated targets at {limit}")
            break
        raw = raw.strip()
        if not raw:
            continue
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            if not is_allowed(raw, config):
                rejected.append(raw)
                continue
            host = _host_of(raw)
            try:
                addr = str(ipaddress.ip_address(host))
            except ValueError:
                addr = socket.gethostbyname(host)
            if not is_allowed(addr, config):
                rejected.append(raw)
                continue
            port_part = raw[len(host) :]
            out.append(addr + port_part if port_part.startswith(":") else addr)
            continue

        if not is_allowed(str(net.network_address), config):
            rejected.append(raw)
            continue
        count = 0
        for candidate in net.hosts():
            if count >= cap:
                out.append(f"# truncated {raw} at {cap} hosts")
                break
            if not is_allowed(str(candidate), config):
                rejected.append(str(candidate))
                continue
            out.append(str(candidate))
            count += 1

    return out, rejected
