from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterable, Sequence

from .policy import Policy
from .private_io import harden_permissions, private_opener

DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 5050
PROXY_ID = "100"
GATEWAY_DIRECT_APPLICATIONS = "secureshield"
POLICY_PROXY_APPLICATIONS = "com.vandyke.SecureCRT;com.luckymarmot.Paw;com.apple.Safari;com.dbeaver.product.ultimate;com.apple.python3;org.python.python;Taurus;com.install4j.8590-9381-8680-5625.23"


def unique(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        normalized = str(value or "").strip()
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        result.append(normalized)
    return result


def is_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def is_ipv4_range(value: str) -> bool:
    if "-" not in value:
        return False
    start, end = value.split("-", 1)
    return is_ipv4(start) and is_ipv4(end)


def is_dns_name(value: str) -> bool:
    if len(value) > 253 or "." not in value:
        return False
    if "-" in value and re.fullmatch(r"[0-9.-]+", value):
        return False
    label = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
    return all(label.match(part) for part in value.rstrip(".").split("."))


def is_proxifier_target(value: str) -> bool:
    value = value.strip()
    if not value or "/" in value or ":" in value:
        return False
    if is_ipv4(value) or is_ipv4_range(value):
        return True
    if re.fullmatch(r"[0-9.]+-[0-9.]+", value):
        return False
    return is_dns_name(value)


def policy_targets(policy: Policy) -> list[str]:
    values = [
        policy.resource_host,
        policy.resource_ip,
        policy.actual_resource_ip or "",
        policy.target_host,
        policy.ip_range or "",
    ]
    return unique(value for value in values if is_proxifier_target(value))


def target_sort_key(value: str) -> tuple[int, tuple[int, ...], str]:
    if is_ipv4(value):
        return (1, tuple(int(part) for part in value.split(".")), value)
    if is_ipv4_range(value):
        start = value.split("-", 1)[0]
        return (2, tuple(int(part) for part in start.split(".")), value)
    return (0, (), value.lower())


def sort_targets(values: Iterable[str]) -> list[str]:
    return sorted(unique(values), key=target_sort_key)


def add_text(parent: ET.Element, tag: str, text: str | int) -> ET.Element:
    element = ET.SubElement(parent, tag)
    element.text = str(text)
    return element


def add_rule(
    rule_list: ET.Element,
    name: str,
    action_type: str,
    action_value: str | None = None,
    *,
    targets: list[str] | None = None,
    ports: str | None = None,
    applications: str | None = None,
) -> ET.Element:
    rule = ET.SubElement(rule_list, "Rule", {"enabled": "true"})
    add_text(rule, "Name", name)
    if applications:
        add_text(rule, "Applications", applications)
    if targets:
        add_text(rule, "Targets", "; ".join(targets))
    if ports:
        add_text(rule, "Ports", ports)
    action = ET.SubElement(rule, "Action", {"type": action_type})
    if action_value:
        action.text = action_value
    return rule


def gateway_targets(policies: Sequence[Policy]) -> tuple[list[str], str | None]:
    targets = unique(policy.gateway_host for policy in policies)
    ports = unique(str(policy.gateway_port) for policy in policies if policy.gateway_port)
    return targets, ",".join(ports) or None


def build_profile(
    policies: Sequence[Policy],
    *,
    proxy_host: str = DEFAULT_PROXY_HOST,
    proxy_port: int = DEFAULT_PROXY_PORT,
) -> ET.ElementTree:
    root = ET.Element(
        "ProxifierProfile",
        {"version": "101", "platform": "Mac", "product_id": "0", "product_minver": "310"},
    )

    options = ET.SubElement(root, "Options")
    add_text(options, "Resolve", "true")
    add_text(options, "Encryption", "basic")
    add_text(options, "ConnectionLoopDetection", "true")

    proxy_list = ET.SubElement(root, "ProxyList")
    proxy = ET.SubElement(proxy_list, "Proxy", {"id": PROXY_ID, "type": "SOCKS5"})
    add_text(proxy, "Address", proxy_host)
    add_text(proxy, "Port", proxy_port)
    add_text(proxy, "Options", "48")

    rule_list = ET.SubElement(root, "RuleList")
    add_rule(rule_list, "Localhost Direct", "Direct", targets=["localhost", "127.0.0.1"])

    direct_targets, direct_ports = gateway_targets(policies)
    if direct_targets:
        add_rule(
            rule_list,
            "SecureShield Gateway Direct",
            "Direct",
            targets=direct_targets,
            ports=direct_ports,
            applications=GATEWAY_DIRECT_APPLICATIONS,
        )

    targets = sort_targets(target for policy in policies for target in policy_targets(policy))
    if targets:
        add_rule(
            rule_list,
            "SecureShield Policies",
            "Proxy",
            PROXY_ID,
            targets=targets,
            applications=POLICY_PROXY_APPLICATIONS,
        )

    add_rule(rule_list, "Default", "Direct")
    ET.indent(root, space="  ")
    return ET.ElementTree(root)


def write_proxifier_profile(
    path: str | Path,
    policies: Sequence[Policy],
    *,
    proxy_host: str = DEFAULT_PROXY_HOST,
    proxy_port: int = DEFAULT_PROXY_PORT,
) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    profile = build_profile(policies, proxy_host=proxy_host, proxy_port=proxy_port)
    with open(str(output), "wb", opener=private_opener) as handle:
        profile.write(handle, encoding="utf-8", xml_declaration=True)
    harden_permissions(str(output))
