"""Network hardening: trusted-proxy client IP resolution and DNS-pinned public upstream resolution."""
import asyncio
import ipaddress
import os
import socket

from fastapi import HTTPException


def _trusted() -> list:
    nets = []
    for part in os.environ.get("TRUSTED_PROXIES", "").split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


TRUSTED = _trusted()


def _is_trusted(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in TRUSTED)


def client_ip(peer: str, xff: str) -> str:
    """Only believe X-Forwarded-For when the direct peer is a trusted proxy; then take the
    right-most hop that is not itself a trusted proxy (left-most values are client-controlled)."""
    if not _is_trusted(peer):
        return peer
    hops = [h.strip() for h in xff.split(",") if h.strip()]
    for hop in reversed(hops):
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            return peer
        if not _is_trusted(hop):
            return hop
    return hops[0] if hops else peer


async def resolve_public(host: str) -> str:
    """Resolve a hostname and return one address, refusing if ANY address is non-public.
    Callers connect to this exact IP (DNS pinning) so a rebinding answer can't swap it later."""
    if not host:
        raise HTTPException(status_code=400, detail="Upstream has no host")
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise HTTPException(status_code=400, detail=f"Cannot resolve {host}")
    addrs = [info[4][0] for info in infos]
    for a in addrs:
        if not ipaddress.ip_address(a).is_global:
            raise HTTPException(status_code=400, detail="Private or internal addresses are refused (SSRF protection)")
    v4 = [a for a in addrs if ":" not in a]
    return (v4 or addrs)[0]
