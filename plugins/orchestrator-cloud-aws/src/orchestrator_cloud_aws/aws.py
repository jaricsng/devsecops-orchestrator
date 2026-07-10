"""Thin boto3 session/client helpers.

Kept minimal so checks receive ready-made clients and tests can inject
moto-backed clients directly.
"""

from __future__ import annotations

from typing import Any

import boto3


def build_session(*, profile: str | None = None, region: str | None = None) -> boto3.Session:
    return boto3.Session(profile_name=profile, region_name=region)


def build_client(service: str, session: boto3.Session | None = None, **kwargs: Any) -> Any:
    session = session or build_session(**kwargs)
    return session.client(service)


def resolve_account(session: boto3.Session) -> str | None:
    """Best-effort AWS account id via STS; ``None`` if credentials can't resolve."""
    try:
        return str(session.client("sts").get_caller_identity()["Account"])
    except Exception:  # noqa: BLE001 - account id is informational only
        return None
