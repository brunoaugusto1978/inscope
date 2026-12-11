#!/usr/bin/env python3
"""Authoritative Tier -> capability mapping for h1-monitor.

The goal is to make the runner and the recon engine agree on what each Tier
actually means. Capabilities are intentionally explicit so new hunting modules
must opt in to a Tier instead of silently running everywhere.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import FrozenSet


DISCOVERY = "discovery"
JS_SURFACE = "js_surface"
API_INTEL = "api_intel"
DNS_TAKEOVER = "dns_takeover"
COOKIE_SECURITY = "cookie_security"
PATH_DISCOVERY = "path_discovery"
JS_SECRET_SCAN = "js_secret_scan"
NUCLEI_SAFE = "nuclei_safe"
IDOR_DISCOVERY = "idor_discovery"
S3_VERIFY = "s3_verify"
S3_MINE = "s3_mine"
CLOUD_STORAGE_DISCOVERY = "cloud_storage_discovery"
API_ACTIVE_VALIDATION = "api_active_validation"
API_SENSITIVE_VALIDATION = "api_sensitive_validation"
AUTH_BYPASS = "auth_bypass"
SSRF_OOB = "ssrf_oob"
XSS_REFLECTED = "xss_reflected"
CORS_MISCONFIG = "cors_misconfig"
SSTI_PROBE = "ssti"
GRAPHQL_INTROSPECT = "graphql_introspect"


_TIER_CAPABILITIES: dict[int, FrozenSet[str]] = {
    1: frozenset({
        DISCOVERY,
        JS_SURFACE,
    }),
    2: frozenset({
        DISCOVERY,
        JS_SURFACE,
        API_INTEL,
        DNS_TAKEOVER,
        COOKIE_SECURITY,
        PATH_DISCOVERY,
        JS_SECRET_SCAN,
        NUCLEI_SAFE,
        IDOR_DISCOVERY,
        S3_VERIFY,
        S3_MINE,
        CLOUD_STORAGE_DISCOVERY,
        XSS_REFLECTED,
        CORS_MISCONFIG,
        SSTI_PROBE,
        GRAPHQL_INTROSPECT,
    }),
    3: frozenset({
        DISCOVERY,
        JS_SURFACE,
        API_INTEL,
        DNS_TAKEOVER,
        COOKIE_SECURITY,
        PATH_DISCOVERY,
        JS_SECRET_SCAN,
        NUCLEI_SAFE,
        IDOR_DISCOVERY,
        S3_VERIFY,
        S3_MINE,
        CLOUD_STORAGE_DISCOVERY,
        API_ACTIVE_VALIDATION,
        API_SENSITIVE_VALIDATION,
        AUTH_BYPASS,
        SSRF_OOB,
        XSS_REFLECTED,
        CORS_MISCONFIG,
        SSTI_PROBE,
        GRAPHQL_INTROSPECT,
    }),
}


@dataclass(frozen=True)
class HuntProfile:
    tier: int
    capabilities: FrozenSet[str]
    enable_oob: bool = False
    enable_sensitive_validation: bool = False

    def has(self, capability: str) -> bool:
        if (
            capability == SSRF_OOB
            and not self.enable_oob
        ):
            return False

        if (
            capability == API_SENSITIVE_VALIDATION
            and not self.enable_sensitive_validation
        ):
            return False

        return capability in self.capabilities

    def as_dict(self) -> dict:
        enabled = sorted(
            c
            for c in self.capabilities
            if (
                (
                    c != SSRF_OOB
                    or self.enable_oob
                )
                and (
                    c != API_SENSITIVE_VALIDATION
                    or self.enable_sensitive_validation
                )
            )
        )

        return {
            "tier":
                self.tier,

            "enable_oob":
                self.enable_oob,

            "enable_sensitive_validation":
                self.enable_sensitive_validation,

            "capabilities":
                enabled,
        }


def profile_for_tier(
    tier: int,
    *,
    enable_oob: bool = False,
    enable_sensitive_validation: bool = False,
) -> HuntProfile:
    if tier not in _TIER_CAPABILITIES:
        raise ValueError(
            f"Unsupported hunting tier: {tier}"
        )

    return HuntProfile(
        tier=tier,
        capabilities=_TIER_CAPABILITIES[tier],
        enable_oob=bool(enable_oob),
        enable_sensitive_validation=bool(
            enable_sensitive_validation
        ),
    )


def has_capability(
    tier: int,
    capability: str,
    *,
    enable_oob: bool = False,
    enable_sensitive_validation: bool = False,
) -> bool:
    return profile_for_tier(
        tier,
        enable_oob=enable_oob,
        enable_sensitive_validation=(
            enable_sensitive_validation
        ),
    ).has(capability)
