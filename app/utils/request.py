from ipaddress import ip_address, ip_network

from fastapi import Request

from app.core.config import settings


def get_client_ip(request: Request) -> str:
    direct_ip = request.client.host if request.client else ""
    if not direct_ip:
        return "unknown"

    trusted_proxy_entries = [
        value.strip()
        for value in settings.TRUSTED_PROXY_IPS.split(",")
        if value.strip()
    ]
    try:
        direct_address = ip_address(direct_ip)
    except ValueError:
        return direct_ip

    trusted_direct_peer = False
    for entry in trusted_proxy_entries:
        try:
            trusted_direct_peer = direct_address in ip_network(entry, strict=False)
        except ValueError:
            try:
                trusted_direct_peer = direct_address == ip_address(entry)
            except ValueError:
                trusted_direct_peer = False
        if trusted_direct_peer:
            break
    if not trusted_direct_peer:
        return direct_ip

    forwarded_for = request.headers.get("x-forwarded-for")
    if not forwarded_for:
        return direct_ip

    for candidate in reversed([value.strip() for value in forwarded_for.split(",")]):
        try:
            candidate_address = ip_address(candidate)
        except ValueError:
            continue
        candidate_is_trusted = False
        for entry in trusted_proxy_entries:
            try:
                candidate_is_trusted = candidate_address in ip_network(
                    entry,
                    strict=False,
                )
            except ValueError:
                try:
                    candidate_is_trusted = candidate_address == ip_address(entry)
                except ValueError:
                    candidate_is_trusted = False
            if candidate_is_trusted:
                break
        if not candidate_is_trusted:
            return candidate
    return direct_ip
