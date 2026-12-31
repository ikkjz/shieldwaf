"""HTTPS 终止：按 SNI 从宝塔站点配置里挑证书。"""
from __future__ import annotations

import ssl
from typing import Any


def build_server_context(state: Any) -> ssl.SSLContext | None:
    """没有可用站点证书时返回 None（调用方跳过 HTTPS 监听）。"""
    certs = getattr(state, "_certs", None) or {}
    if not certs:
        from . import nginx_scan

        certs = nginx_scan.ssl_certs()
        state._certs = certs
    if not certs:
        return None

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    default_cert = None
    for pair in certs.values():
        default_cert = pair
        break
    try:
        ctx.load_cert_chain(default_cert[0], default_cert[1])
    except (OSError, ssl.SSLError):
        return None

    cache: dict[tuple[str, str], ssl.SSLContext] = {}

    def sni_callback(sslobj: ssl.SSLSocket, server_name: str | None, initial_ctx: ssl.SSLContext) -> None:
        pair = state.cert_for(server_name)
        if not pair:
            return
        hit = cache.get(pair)
        if hit is None:
            try:
                hit = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                hit.minimum_version = ssl.TLSVersion.TLSv1_2
                hit.load_cert_chain(pair[0], pair[1])
            except (OSError, ssl.SSLError):
                return
            cache[pair] = hit
        sslobj.context = hit

    ctx.set_servername_callback(sni_callback)
    return ctx
