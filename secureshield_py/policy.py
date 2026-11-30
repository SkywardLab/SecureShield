from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .private_io import harden_permissions, open_private_text


@dataclass(frozen=True)
class Policy:
    resource_host: str
    resource_ip: str
    gateway_host: str
    gateway_port: int
    resource_port: int
    protocol: str = "TCP"
    actual_resource_ip: Optional[str] = None
    ip_range: Optional[str] = None
    ip_cidrs: Tuple[str, ...] = ()

    @classmethod
    def from_api(cls, raw: Dict[str, Any]) -> "Policy":
        return cls(
            resource_host=str(raw.get("resourceHost") or raw.get("resourceIP") or ""),
            resource_ip=str(raw.get("resourceIP") or raw.get("resourceHost") or ""),
            gateway_host=str(raw.get("GatewayIP") or raw.get("gatewayIP") or ""),
            gateway_port=int(raw.get("gatewayPort") or 8443),
            resource_port=int(raw.get("resourcePort") or 8443),
            protocol=str((raw.get("services") or [{}])[0].get("protocol", "TCP")),
            actual_resource_ip=raw.get("actualResourceIp"),
            ip_range=raw.get("ipRange"),
            ip_cidrs=tuple(raw.get("ipCIDR") or ()),
        )

    @property
    def target_host(self) -> str:
        return self.actual_resource_ip or self.resource_ip or self.resource_host

    def readable(self, idx: int) -> Dict[str, Any]:
        return {
            "index": idx,
            "resource_host": self.resource_host,
            "resource_ip": self.resource_ip,
            "actual_resource_ip": self.actual_resource_ip or "",
            "target_host": self.target_host,
            "resource_port": self.resource_port,
            "protocol": self.protocol,
            "gateway": f"{self.gateway_host}:{self.gateway_port}",
            "ip_range": self.ip_range or "",
            "ip_cidrs": list(self.ip_cidrs),
            "manual_forward": f"send local traffic to 127.0.0.1:5050 after selecting this policy",
        }

    def contains_host(self, host: str) -> bool:
        values = [self.resource_host, self.resource_ip, self.actual_resource_ip or "", self.target_host]
        if any(v.lower() == host.lower() for v in values if v):
            return True
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        for cidr in self.ip_cidrs:
            try:
                if ip in ipaddress.ip_network(cidr, strict=False):
                    return True
            except ValueError:
                continue
        if self.ip_range and "-" in self.ip_range:
            start, end = self.ip_range.split("-", 1)
            try:
                return ipaddress.ip_address(start.strip()) <= ip <= ipaddress.ip_address(end.strip())
            except ValueError:
                return False
        return False



def write_readable_policies(path: str, policies: List[Policy]) -> None:
    rows = [p.readable(i) for i, p in enumerate(policies, 1)]
    with open_private_text(path) as f:
        f.write("# SecureShield readable policies\n")
        f.write("# Use --target-index <index> or --target-host <host> to choose where 127.0.0.1:5050 forwards.\n\n")
        for row in rows:
            f.write(
                f"[{row['index']}] {row['resource_host']} -> {row['target_host']}:{row['resource_port']} "
                f"via {row['gateway']} {row['protocol']}\n"
            )
            f.write(f"    resource_ip: {row['resource_ip']}\n")
            if row["actual_resource_ip"]:
                f.write(f"    actual_resource_ip: {row['actual_resource_ip']}\n")
            if row["ip_range"]:
                f.write(f"    ip_range: {row['ip_range']}\n")
            f.write("\n")
        f.write("\nJSON:\n")
        json.dump(rows, f, ensure_ascii=False, indent=2)
        f.write("\n")
    harden_permissions(path)
