"""Notice rendering and license phrases (ARCHITECTURE §2.2)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from .config import Config, IdentityConfig
from .errors import ConfigError

_CC = {
    "CC-BY-4.0": ("CC BY 4.0", "by"),
    "CC-BY-SA-4.0": ("CC BY-SA 4.0", "by-sa"),
    "CC-BY-ND-4.0": ("CC BY-ND 4.0", "by-nd"),
    "CC-BY-NC-4.0": ("CC BY-NC 4.0", "by-nc"),
    "CC-BY-NC-SA-4.0": ("CC BY-NC-SA 4.0", "by-nc-sa"),
    "CC-BY-NC-ND-4.0": ("CC BY-NC-ND 4.0", "by-nc-nd"),
}

LICENSES: dict[str, tuple[str, str | None]] = {
    "all-rights-reserved": ("All rights reserved.", None)
}
for _id, (_label, _slug) in _CC.items():
    _url = f"https://creativecommons.org/licenses/{_slug}/4.0/"
    LICENSES[_id] = (f"Licensed under {_label} ({_url}).", _url)


@dataclass(frozen=True)
class Identity:
    """Identity passed to handlers. ``phone`` is None unless --include-phone."""

    name: str
    email: str
    phone: str | None = None
    url: str | None = None

    @classmethod
    def from_config(cls, ident: IdentityConfig, *, include_phone: bool) -> Identity:
        return cls(
            name=ident.name,
            email=ident.email,
            phone=ident.phone if include_phone else None,
            url=ident.url,
        )


@dataclass(frozen=True)
class RenderedNotice:
    year: str
    notice: str
    image_text: str
    license_id: str
    license_phrase: str
    license_url: str | None
    contact: str
    extended: str = ""
    tdm_reserved: bool = False
    verify_url: str | None = None


def render_year(spec: str, created: datetime) -> str:
    if spec == "auto":
        return str(created.year)
    m = re.match(r"^(\d{4})\s*[-–]\s*(\d{4})$", spec)
    if m:
        return f"{m.group(1)}–{m.group(2)}"
    return spec


def license_info(cfg: Config, license_override: str | None) -> tuple[str, str, str | None]:
    lid = license_override or cfg.notice.license
    if lid == "custom":
        text = cfg.notice.license_text.strip()
        if not text:
            raise ConfigError("license 'custom' needs notice.license_text")
        return lid, text, None
    if lid not in LICENSES:
        raise ConfigError(f"unknown license {lid!r}; choose one of {', '.join(LICENSES)} or custom")
    phrase, url = LICENSES[lid]
    return lid, phrase, url


ARR_SENTENCE = (
    "No part of this work may be reproduced, distributed, modified or used to create "
    "derivative works without prior written permission of the author."
)
TDM_SENTENCE = "Text and data mining and AI training are not permitted."


def render_notice(
    cfg: Config,
    identity: Identity,
    created: datetime,
    license_override: str | None = None,
    tdm_override: bool | None = None,
) -> RenderedNotice:
    year = render_year(cfg.notice.year, created)
    lid, phrase, url = license_info(cfg, license_override)
    fields = {
        "year": year,
        "name": identity.name,
        "email": identity.email,
        "license_phrase": phrase,
    }
    notice = " ".join(cfg.notice.template.format(**fields).split())
    image_text = " ".join(cfg.notice.image_template.format(**fields).split())
    contact = identity.email if identity.phone is None else f"{identity.email} | {identity.phone}"
    tdm = cfg.notice.tdm_reservation if tdm_override is None else tdm_override
    verify_url = cfg.notice.verify_url or None
    parts = [notice]
    if lid == "all-rights-reserved":
        parts.append(ARR_SENTENCE)
    if tdm:
        parts.append(TDM_SENTENCE)
    if verify_url:
        parts.append(f"Authenticity can be verified with the author's public key: {verify_url}.")
    return RenderedNotice(
        year=year,
        notice=notice,
        image_text=image_text,
        license_id=lid,
        license_phrase=phrase,
        license_url=url,
        contact=contact,
        extended=" ".join(parts),
        tdm_reserved=tdm,
        verify_url=verify_url,
    )
