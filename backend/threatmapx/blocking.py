"""Decides which addresses may be blocked. Blocking the wrong one is worse than missing an attacker."""
from __future__ import annotations

import ipaddress

# Blocking a proxy's address cuts off every visitor who comes through it.
# From https://www.cloudflare.com/ips/ (list last changed by Cloudflare on 28 September 2023).
CLOUDFLARE = tuple(map(ipaddress.ip_network, (
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
    "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15", "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
)))


def parse_target(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """A single IPv4 address, or an IPv6 /64."""
    try:
        network = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None
    if network.version == 4:
        return network if network.prefixlen == 32 else None
    return network if network.prefixlen == 64 else network.supernet(new_prefix=64) if network.prefixlen > 64 else None


def refuse_reason(ip: str, never_block: list[str]) -> str | None:
    """Why this address must not be blocked, or None if blocking it is fine."""
    network = parse_target(ip)
    if network is None:
        return "Only a single address can be blocked."
    if not network.network_address.is_global:
        return "This is a private or reserved address, so it belongs to your own network."
    if any(network.version == n.version and network.subnet_of(n) for n in CLOUDFLARE):
        return ("This address belongs to Cloudflare, so blocking it would block real visitors. "
                "Set up real_ip in nginx to see the visitor's own address.")
    if on_list(ip, never_block):
        return "This address is on your never-block list."
    return None


def on_list(ip: str, never_block: list[str]) -> bool:
    network = parse_target(ip)
    lists = [ipaddress.ip_network(entry, strict=False) for entry in never_block]
    return network is not None and any(n.version == network.version and n.overlaps(network) for n in lists)


def display(ip: str) -> str:
    network = parse_target(ip)
    if network is None:
        return ip
    return str(network.network_address) if network.version == 4 else str(network)
