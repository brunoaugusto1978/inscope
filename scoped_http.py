#!/usr/bin/env python3
"""
scoped_http.py — transporte HTTP seguro para hunting autorizado.

Contrato:
- valida o host inicial com ScopeGuard;
- revalida CADA redirect antes de segui-lo;
- bloqueia IPs privados/loopback/link-local/reservados por padrão;
- TLS verification é obrigatória (verify=False é recusado);
- redirects são seguidos manualmente para preservar a fronteira de escopo.

A camada é deliberadamente pequena: scanners/probes devem reutilizá-la em vez de
chamar requests.* diretamente quando operarem sobre ativos do programa.
"""

from __future__ import annotations
import os

import ipaddress
import pathlib
import socket
from dataclasses import dataclass
from typing import Callable, Iterable
from urllib.parse import urljoin, urlparse

import requests

from scope_guard import DEFAULT_ROOTS_DIR, ScopeValidationError, assert_in_scope


REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
DEFAULT_MAX_REDIRECTS = 5


class ScopedHttpError(RuntimeError):
    """Erro de transporte/boundary do Scoped HTTP."""


class UnsafeDestinationError(ScopedHttpError):
    """Destino recusado antes da requisição de rede."""


class RedirectLimitError(ScopedHttpError):
    """Quantidade de redirects excedeu o limite configurado."""


@dataclass(frozen=True)
class DestinationDecision:
    url: str
    host: str
    matched_root: str
    resolved_ips: tuple[str, ...]


Resolver = Callable[[str, int | None], Iterable[tuple]]


def _resolve_ips(host: str, resolver: Resolver = socket.getaddrinfo) -> tuple[str, ...]:
    """Resolve A/AAAA e retorna IPs únicos, sem tocar HTTP."""
    try:
        answers = resolver(host, None)
    except socket.gaierror as exc:
        raise UnsafeDestinationError(f"dns_resolution_failed:{host}:{exc}") from exc

    ips: set[str] = set()
    for answer in answers:
        try:
            sockaddr = answer[4]
            if sockaddr:
                ips.add(str(sockaddr[0]))
        except (IndexError, TypeError):
            continue

    if not ips:
        raise UnsafeDestinationError(f"dns_resolution_empty:{host}")

    return tuple(sorted(ips))


def _ip_is_unsafe(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    return any(
        (
            ip.is_private,
            ip.is_loopback,
            ip.is_link_local,
            ip.is_reserved,
            ip.is_unspecified,
            ip.is_multicast,
        )
    )


def validate_destination(
    handle: str,
    url: str,
    *,
    roots_dir: pathlib.Path = DEFAULT_ROOTS_DIR,
    allow_private: bool = False,
    resolver: Resolver = socket.getaddrinfo,
) -> DestinationDecision:
    """Valida scheme, escopo e classe dos IPs antes de qualquer request."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise UnsafeDestinationError(f"unsupported_scheme:{parsed.scheme or 'empty'}")

    host = parsed.hostname or ""
    if not host:
        raise UnsafeDestinationError("missing_hostname")

    try:
        scope = assert_in_scope(handle, host, roots_dir)
    except ScopeValidationError as exc:
        raise UnsafeDestinationError(f"out_of_scope:{host}:{exc}") from exc

    resolved_ips = _resolve_ips(host, resolver)
    if not allow_private:
        unsafe = [ip for ip in resolved_ips if _ip_is_unsafe(ip)]
        if unsafe:
            raise UnsafeDestinationError(
                "unsafe_ip:" + host + ":" + ",".join(sorted(unsafe))
            )

    return DestinationDecision(
        url=url,
        host=host,
        matched_root=str(scope.get("matched_root") or ""),
        resolved_ips=resolved_ips,
    )


def required_research_headers(
    headers: dict | None = None,
) -> dict:
    """
    Apply the program-required research header centrally.

    H1_HEADER must use the standard:
        Header-Name: value

    When configured, its value is authoritative and
    overrides a caller-provided header with the same name.
    """
    merged = dict(headers or {})

    configured = os.getenv(
        "H1_HEADER",
        "",
    ).strip()

    if not configured:
        return merged

    if ":" not in configured:
        raise ValueError(
            "invalid_H1_HEADER_expected_name_colon_value"
        )

    name, value = configured.split(":", 1)

    name = name.strip()
    value = value.strip()

    if not name or not value:
        raise ValueError(
            "invalid_H1_HEADER_empty_name_or_value"
        )

    merged[name] = value

    return merged


def scoped_request(
    session: requests.Session,
    method: str,
    url: str,
    *,
    handle: str,
    roots_dir: pathlib.Path = DEFAULT_ROOTS_DIR,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    follow_redirects: bool = True,
    allow_private: bool = False,
    resolver: Resolver = socket.getaddrinfo,
    **kwargs,
):
    """
    Executa request com redirects manuais e revalidação de boundary por salto.

    verify=False é proibido. Chamadores que precisem de CA privada devem passar
    verify="/caminho/ca.pem", preservando validação TLS.
    """
    kwargs["headers"] = required_research_headers(
        kwargs.get("headers")
    )

    if kwargs.get("verify") is False:
        raise UnsafeDestinationError("tls_verification_cannot_be_disabled")

    kwargs.pop("allow_redirects", None)
    kwargs.setdefault("verify", True)

    current_url = url
    current_method = method.upper()

    for redirect_count in range(max_redirects + 1):
        validate_destination(
            handle,
            current_url,
            roots_dir=roots_dir,
            allow_private=allow_private,
            resolver=resolver,
        )

        response = session.request(
            current_method,
            current_url,
            allow_redirects=False,
            **kwargs,
        )

        # Alguns validators precisam observar o 3xx original (por exemplo,
        # Open Redirect, Host Header e Auth Bypass). O destino inicial ainda
        # passa por ScopeGuard/IP/TLS, mas nenhum Location é seguido neste modo.
        if not follow_redirects:
            return response

        location = response.headers.get("Location")
        if response.status_code not in REDIRECT_STATUS_CODES or not location:
            return response

        if redirect_count >= max_redirects:
            raise RedirectLimitError(f"redirect_limit_exceeded:{max_redirects}")

        current_url = urljoin(current_url, location)

        # Comportamento compatível com browsers/requests para redirects comuns.
        if response.status_code == 303 or (
            response.status_code in {301, 302} and current_method == "POST"
        ):
            current_method = "GET"
            kwargs.pop("data", None)
            kwargs.pop("json", None)

    raise RedirectLimitError(f"redirect_limit_exceeded:{max_redirects}")


def scoped_get(
    session: requests.Session,
    url: str,
    *,
    handle: str,
    roots_dir: pathlib.Path = DEFAULT_ROOTS_DIR,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    follow_redirects: bool = True,
    allow_private: bool = False,
    resolver: Resolver = socket.getaddrinfo,
    **kwargs,
):
    return scoped_request(
        session,
        "GET",
        url,
        handle=handle,
        roots_dir=roots_dir,
        max_redirects=max_redirects,
        follow_redirects=follow_redirects,
        allow_private=allow_private,
        resolver=resolver,
        **kwargs,
    )
