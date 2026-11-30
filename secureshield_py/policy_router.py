from __future__ import annotations

import ipaddress
from typing import Sequence

from .policy import Policy
from .proxy_config import ProxyConfig


def looks_like_gateway_self_loop(host: str, port: int, policies: Sequence[Policy]) -> bool:
    if not any(policy.gateway_port == port for policy in policies):
        return False
    if any(policy.gateway_host.lower() == host.lower() for policy in policies if policy.gateway_host):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_global


def format_policy_miss(host: str, port: int, policies: Sequence[Policy]) -> str:
    message = f"target host not found in policies: {host}"
    if looks_like_gateway_self_loop(host, port, policies):
        gateways = sorted({f"{policy.gateway_host}:{policy.gateway_port}" for policy in policies if policy.gateway_host})
        gateway_list = ", ".join(gateways)
        message += (
            "; possible Proxifier gateway self-loop: the SecureShield/python process is being routed "
            "back into this local SOCKS listener while opening its TLS gateway connection"
        )
        if gateway_list:
            message += f"; add Proxifier Direct rules for the SecureShield/python process and gateway(s): {gateway_list}"
    return message


class PolicyRouter:
    def __init__(self, policies: Sequence[Policy], config: ProxyConfig):
        self.policies = list(policies)
        self.config = config

    def choose_default(self) -> Policy:
        self._require_policies()
        if self.config.target_index is not None:
            idx = self.config.target_index - 1
            if idx < 0 or idx >= len(self.policies):
                raise RuntimeError(f"target index out of range: {self.config.target_index}")
            return self.policies[idx]
        if self.config.target_host:
            return self._choose_matching_host(self.config.target_host)
        return self.policies[0]

    def choose_for_host(self, host: str) -> Policy:
        # Every per-connection request is authorized against the loaded policy set.
        # target_index pins the *default* policy for raw mode (see choose_default);
        # it must never stand in for the host check, or a pinned policy would accept
        # any destination the client asks for.
        self._require_policies()
        if host:
            return self._choose_matching_host(host)
        raise RuntimeError(f"target host not found in policies: {host}")

    def choose_for_request(self, host: str, port: int) -> Policy:
        try:
            return self.choose_for_host(host)
        except RuntimeError as exc:
            raise RuntimeError(format_policy_miss(host, port, self.policies)) from exc

    def destination_host(self, policy: Policy) -> str:
        if self.config.destination_host:
            return self.config.destination_host
        if self.config.target_host and policy.contains_host(self.config.target_host):
            return self.config.target_host
        return policy.target_host

    def destination_port(self, policy: Policy, requested_port: int | None = None) -> int:
        if self.config.target_port:
            return self.config.target_port
        if requested_port is not None:
            return requested_port
        return policy.resource_port

    def _require_policies(self) -> None:
        if not self.policies:
            raise RuntimeError("policy list is empty")

    def _choose_matching_host(self, host: str) -> Policy:
        for policy in self.policies:
            if policy.contains_host(host):
                return policy
        raise RuntimeError(f"target host not found in policies: {host}")
