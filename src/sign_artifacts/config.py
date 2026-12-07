"""Config dataclasses, TOML load/save and validation (ARCHITECTURE §2.1)."""

from __future__ import annotations

import re
import string
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal, cast

import tomli_w

from . import paths
from .errors import ConfigError

SCHEMA = 1
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+$")
YEAR_RE = re.compile(r"^(auto|\d{4}|(\d{4})[-–](\d{4}))$")
URL_RE = re.compile(r"^https?://\S+$")
WatermarkMode = Literal["corner", "tiled", "none"]
WATERMARK_MODES = ("corner", "tiled", "none")
TEMPLATE_FIELDS = frozenset({"year", "name", "email", "license_phrase"})
POSITIONS = frozenset({"bottom-right", "bottom-left", "top-right", "top-left"})
DEFAULT_TEMPLATE = "© {year} {name}. {license_phrase}"
DEFAULT_IMAGE_TEMPLATE = "© {year} {name}"


@dataclass(frozen=True)
class IdentityConfig:
    name: str
    email: str
    phone: str | None = None
    url: str | None = None


@dataclass(frozen=True)
class NoticeConfig:
    year: str = "auto"
    license: str = "all-rights-reserved"
    license_text: str = ""
    verify_url: str | None = None
    tdm_reservation: bool = False
    template: str = DEFAULT_TEMPLATE
    image_template: str = DEFAULT_IMAGE_TEMPLATE


@dataclass(frozen=True)
class ImageConfig:
    watermark: WatermarkMode = "corner"
    position: str = "bottom-right"
    opacity: float = 0.6
    tiled_opacity: float = 0.2
    scale: float = 0.035
    font_path: str | None = None
    jpeg_quality: int = 95
    strip_gps: bool = True
    strip_device_ids: bool = True


@dataclass(frozen=True)
class PdfConfig:
    footer: bool = True
    font_size: float = 7.0


@dataclass(frozen=True)
class Config:
    identity: IdentityConfig
    notice: NoticeConfig = NoticeConfig()
    image: ImageConfig = ImageConfig()
    pdf: PdfConfig = PdfConfig()
    active_key: str | None = None


def _has_control(s: str) -> bool:
    from .textsafe import first_unsafe

    return first_unsafe(s) is not None


def validate_template(tpl: str, what: str) -> None:
    try:
        fields = [f for _, f, _, _ in string.Formatter().parse(tpl) if f is not None]
    except ValueError as e:
        raise ConfigError(f"{what}: invalid template: {e}") from None
    for f in fields:
        if f == "phone":
            raise ConfigError(
                f"{what}: {{phone}} is not allowed in templates; "
                "the phone is added only with --include-phone"
            )
        if f not in TEMPLATE_FIELDS:
            allowed = " ".join("{" + x + "}" for x in sorted(TEMPLATE_FIELDS))
            raise ConfigError(f"{what}: unknown field {{{f}}}; allowed: {allowed}")


def validate(cfg: Config) -> None:
    from .notice import LICENSES  # local import to avoid a cycle

    ident = cfg.identity
    if not ident.name.strip() or _has_control(ident.name):
        raise ConfigError("identity.name must be non-empty and contain no control characters")
    if not EMAIL_RE.match(ident.email):
        raise ConfigError(f"identity.email is not a valid address: {ident.email!r}")
    for label, val in (("identity.phone", ident.phone), ("identity.url", ident.url)):
        if val is not None and _has_control(val):
            raise ConfigError(f"{label} contains control characters")
    if ident.url is not None and not URL_RE.match(ident.url):
        raise ConfigError("identity.url must start with https:// or http://")
    n = cfg.notice
    m = YEAR_RE.match(n.year)
    if not m:
        raise ConfigError("notice.year must be 'auto', 'YYYY' or 'YYYY-YYYY'")
    if m.group(2) and int(m.group(2)) > int(m.group(3)):
        raise ConfigError("notice.year range must not end before it starts")
    if n.verify_url is not None and not URL_RE.match(n.verify_url):
        raise ConfigError("notice.verify_url must start with https:// or http://")
    if n.license != "custom" and n.license not in LICENSES:
        raise ConfigError(f"notice.license: unknown license {n.license!r}")
    if n.license == "custom" and not n.license_text.strip():
        raise ConfigError("notice.license_text is required when notice.license = 'custom'")
    for label, val in (
        ("notice.license_text", n.license_text),
        ("notice.template", n.template),
        ("notice.image_template", n.image_template),
        ("notice.verify_url", n.verify_url or ""),
        ("identity.email", ident.email),
    ):
        if _has_control(val):
            raise ConfigError(f"{label} contains control, line-separator or bidi characters")
    validate_template(n.template, "notice.template")
    validate_template(n.image_template, "notice.image_template")
    im = cfg.image
    if im.watermark not in WATERMARK_MODES:
        raise ConfigError("image.watermark must be 'corner', 'tiled' or 'none'")
    if im.position not in POSITIONS:
        raise ConfigError(f"image.position must be one of {sorted(POSITIONS)}")
    if not 0.0 <= im.opacity <= 1.0:
        raise ConfigError("image.opacity must be between 0 and 1")
    if not 0.0 <= im.tiled_opacity <= 1.0:
        raise ConfigError("image.tiled_opacity must be between 0 and 1")
    if not 0.0 < im.scale <= 0.5:
        raise ConfigError("image.scale must be in (0, 0.5]")
    if not 1 <= im.jpeg_quality <= 100:
        raise ConfigError("image.jpeg_quality must be 1..100")
    if not 4.0 <= cfg.pdf.font_size <= 72.0:
        raise ConfigError("pdf.font_size must be between 4 and 72")


def _opt(v: Any) -> str | None:
    if v is None:
        return None
    s = str(v)
    return s if s.strip() else None


def _bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    raise ValueError(f"expected true/false, got {v!r}")


def _section(raw: dict[str, Any], name: str) -> dict[str, Any]:
    sec = raw.get(name, {})
    if not isinstance(sec, dict):
        raise ConfigError(f"[{name}] must be a table")
    return sec


def from_dict(raw: dict[str, Any]) -> Config:
    if raw.get("schema", SCHEMA) != SCHEMA:
        raise ConfigError(f"unsupported config schema {raw.get('schema')!r}")
    try:
        ident = _section(raw, "identity")
        if "name" not in ident or "email" not in ident:
            raise ConfigError("[identity] needs 'name' and 'email'")
        n = _section(raw, "notice")
        im = _section(raw, "image")
        pdf = _section(raw, "pdf")
        keys = _section(raw, "keys")
        d_n, d_i, d_p = NoticeConfig(), ImageConfig(), PdfConfig()
        cfg = Config(
            identity=IdentityConfig(
                name=str(ident["name"]),
                email=str(ident["email"]),
                phone=_opt(ident.get("phone")),
                url=_opt(ident.get("url")),
            ),
            notice=NoticeConfig(
                year=str(n.get("year", d_n.year)),
                license=str(n.get("license", d_n.license)),
                license_text=str(n.get("license_text", d_n.license_text)),
                verify_url=_opt(n.get("verify_url")),
                tdm_reservation=_bool(n.get("tdm_reservation", d_n.tdm_reservation)),
                template=str(n.get("template", d_n.template)),
                image_template=str(n.get("image_template", d_n.image_template)),
            ),
            image=ImageConfig(
                watermark=cast(WatermarkMode, str(im.get("watermark", d_i.watermark))),
                position=str(im.get("position", d_i.position)),
                opacity=float(im.get("opacity", d_i.opacity)),
                tiled_opacity=float(im.get("tiled_opacity", d_i.tiled_opacity)),
                scale=float(im.get("scale", d_i.scale)),
                font_path=_opt(im.get("font_path")),
                jpeg_quality=int(im.get("jpeg_quality", d_i.jpeg_quality)),
                strip_gps=_bool(im.get("strip_gps", d_i.strip_gps)),
                strip_device_ids=_bool(im.get("strip_device_ids", d_i.strip_device_ids)),
            ),
            pdf=PdfConfig(
                footer=_bool(pdf.get("footer", d_p.footer)),
                font_size=float(pdf.get("font_size", d_p.font_size)),
            ),
            active_key=_opt(keys.get("active")),
        )
    except (TypeError, ValueError) as e:
        raise ConfigError(f"invalid config value: {e}") from None
    validate(cfg)
    return cfg


def to_dict(cfg: Config) -> dict[str, Any]:
    i, n, im, p = cfg.identity, cfg.notice, cfg.image, cfg.pdf
    return {
        "schema": SCHEMA,
        "identity": {"name": i.name, "email": i.email, "phone": i.phone or "", "url": i.url or ""},
        "notice": {
            "year": n.year,
            "license": n.license,
            "license_text": n.license_text,
            "verify_url": n.verify_url or "",
            "tdm_reservation": n.tdm_reservation,
            "template": n.template,
            "image_template": n.image_template,
        },
        "image": {
            "watermark": im.watermark,
            "position": im.position,
            "opacity": im.opacity,
            "tiled_opacity": im.tiled_opacity,
            "scale": im.scale,
            "font_path": im.font_path or "",
            "jpeg_quality": im.jpeg_quality,
            "strip_gps": im.strip_gps,
            "strip_device_ids": im.strip_device_ids,
        },
        "pdf": {"footer": p.footer, "font_size": p.font_size},
        "keys": {"active": cfg.active_key or ""},
    }


def load_config(path: Path | None = None) -> Config:
    path = path or paths.config_file()
    if not path.exists():
        raise ConfigError(f"no config at {path}; run `sign-artifacts init` first")
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise ConfigError(f"cannot read {path}: {e}") from None
    return from_dict(raw)


def save_config(cfg: Config, path: Path | None = None) -> None:
    validate(cfg)
    path = path or paths.config_file()
    paths.ensure_private_dir(path.parent)
    paths.write_private(path, tomli_w.dumps(to_dict(cfg)))


def set_value(dotted_key: str, value: str, path: Path | None = None) -> Config:
    """`config set notice.license CC-BY-4.0`. Returns the new config."""
    path = path or paths.config_file()
    cfg = load_config(path)
    raw = to_dict(cfg)
    if dotted_key == "keys.active":
        raw["keys"]["active"] = value
    else:
        section, _, key = dotted_key.partition(".")
        if section not in raw or not isinstance(raw[section], dict) or key not in raw[section]:
            raise ConfigError(f"unknown config key {dotted_key!r}")
        current = raw[section][key]
        conv: Any
        if isinstance(current, bool):
            if value.lower() not in ("true", "false", "1", "0", "yes", "no"):
                raise ConfigError(f"{dotted_key} expects true/false")
            conv = value.lower() in ("true", "1", "yes")
        elif isinstance(current, int):
            conv = int(value)
        elif isinstance(current, float):
            conv = float(value)
        else:
            conv = value
        raw[section][key] = conv
    new = from_dict(raw)
    save_config(new, path)
    return new


def with_active_key(cfg: Config, key_id: str | None) -> Config:
    return replace(cfg, active_key=key_id)
