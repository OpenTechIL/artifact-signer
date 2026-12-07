"""M1: paths, config round-trip and validation, notice rendering."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sign_artifacts import paths
from sign_artifacts.config import (
    Config,
    IdentityConfig,
    NoticeConfig,
    from_dict,
    load_config,
    save_config,
    set_value,
    to_dict,
)
from sign_artifacts.errors import ConfigError
from sign_artifacts.notice import LICENSES, Identity, render_notice

NOW = datetime(2026, 5, 1, tzinfo=UTC)


def test_config_dir_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert paths.config_dir() == tmp_path / "home"
    monkeypatch.delenv("SIGN_ARTIFACTS_HOME")
    assert paths.config_dir() == tmp_path / "xdg" / "sign-artifacts"
    monkeypatch.delenv("XDG_CONFIG_HOME")
    assert paths.config_dir() == tmp_path / "fakehome" / ".config" / "sign-artifacts"
    d = paths.config_dir(create=True)
    assert d.is_dir() and (d.stat().st_mode & 0o777) == 0o700


def test_roundtrip(home: Path, config: Config) -> None:
    p = home / "config.toml"
    save_config(config, p)
    assert load_config(p) == config
    assert from_dict(to_dict(config)) == config


def test_missing_config_message(home: Path) -> None:
    with pytest.raises(ConfigError, match="sign-artifacts init"):
        load_config(home / "nope.toml")


@pytest.mark.parametrize("tpl", ["© {year} {phone}", "{name} {phone}"])
def test_template_rejects_phone(config: Config, tpl: str) -> None:
    with pytest.raises(ConfigError, match="phone"):
        from_dict(to_dict(replace(config, notice=NoticeConfig(template=tpl))))


def test_template_rejects_unknown_field(config: Config) -> None:
    with pytest.raises(ConfigError, match="unknown field"):
        from_dict(to_dict(replace(config, notice=NoticeConfig(template="{foo}"))))


@pytest.mark.parametrize("email", ["no-at", "a@", "a b@c"])
def test_bad_email(email: str) -> None:
    with pytest.raises(ConfigError):
        from_dict({"identity": {"name": "X", "email": email}})


def test_bad_name() -> None:
    with pytest.raises(ConfigError):
        from_dict({"identity": {"name": "bad\x07name", "email": "a@b.c"}})
    with pytest.raises(ConfigError):
        from_dict({"identity": {"name": "  ", "email": "a@b.c"}})


def test_custom_license_needs_text() -> None:
    with pytest.raises(ConfigError, match="license_text"):
        from_dict({"identity": {"name": "X", "email": "a@b.c"}, "notice": {"license": "custom"}})


def test_set_value(home: Path, config: Config) -> None:
    p = home / "config.toml"
    save_config(config, p)
    assert set_value("notice.license", "CC-BY-4.0", p).notice.license == "CC-BY-4.0"
    assert set_value("image.opacity", "0.3", p).image.opacity == 0.3
    assert set_value("pdf.footer", "false", p).pdf.footer is False
    assert set_value("image.jpeg_quality", "90", p).image.jpeg_quality == 90
    with pytest.raises(ConfigError):
        set_value("notice.license", "GPL-3", p)
    with pytest.raises(ConfigError):
        set_value("nope.key", "1", p)
    assert load_config(p).notice.license == "CC-BY-4.0"


def _cfg(**notice: str) -> Config:
    return Config(
        identity=IdentityConfig("Test Author", "author@example.invalid", "000-000-0000", None),
        notice=NoticeConfig(**notice),
    )


def test_default_notice_golden() -> None:
    cfg = _cfg()
    n = render_notice(cfg, Identity.from_config(cfg.identity, include_phone=False), NOW)
    assert n.notice == "© 2026 Test Author. All rights reserved."
    assert n.image_text == "© 2026 Test Author"
    assert n.contact == "author@example.invalid"
    assert n.license_url is None


def test_phone_only_with_flag() -> None:
    cfg = _cfg()
    assert Identity.from_config(cfg.identity, include_phone=False).phone is None
    ident = Identity.from_config(cfg.identity, include_phone=True)
    assert render_notice(cfg, ident, NOW).contact == "author@example.invalid | 000-000-0000"


def test_year_range_and_fixed() -> None:
    cfg = _cfg(year="2024-2026")
    ident = Identity.from_config(cfg.identity, include_phone=False)
    assert render_notice(cfg, ident, NOW).notice.startswith("© 2024–2026 Test Author.")
    cfg = _cfg(year="2020")
    assert render_notice(cfg, ident, NOW).year == "2020"


def test_cc_license_and_override() -> None:
    cfg = _cfg(license="CC-BY-NC-ND-4.0")
    ident = Identity.from_config(cfg.identity, include_phone=False)
    n = render_notice(cfg, ident, NOW)
    assert n.license_phrase == (
        "Licensed under CC BY-NC-ND 4.0 (https://creativecommons.org/licenses/by-nc-nd/4.0/)."
    )
    assert n.license_url == "https://creativecommons.org/licenses/by-nc-nd/4.0/"
    n2 = render_notice(cfg, ident, NOW, "all-rights-reserved")
    assert n2.notice.endswith("All rights reserved.")
    assert len(LICENSES) == 7


def test_custom_license() -> None:
    cfg = _cfg(license="custom", license_text="Ask first.")
    n = render_notice(cfg, Identity.from_config(cfg.identity, include_phone=False), NOW)
    assert n.notice.endswith("Ask first.") and n.license_id == "custom"


def test_cli_init_and_config(home: Path) -> None:
    from click.testing import CliRunner

    from sign_artifacts.cli import cli

    r = CliRunner()
    res = r.invoke(
        cli,
        [
            "init",
            "--name",
            "Test Author",
            "--email",
            "author@example.invalid",
            "--phone",
            "000-000-0000",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "keygen" in res.output
    res = r.invoke(cli, ["init", "--name", "X", "--email", "x@y.z"])
    assert res.exit_code == 5 and "--force" in res.output
    res = r.invoke(cli, ["config", "show"])
    assert res.exit_code == 0 and "***-0000" in res.output and "000-000-0000" not in res.output
    res = r.invoke(cli, ["config", "show", "--reveal"])
    assert "000-000-0000" in res.output
    res = r.invoke(cli, ["config", "path"])
    assert res.output.strip() == str(home / "config.toml")
    res = r.invoke(cli, ["config", "set", "notice.license", "CC-BY-4.0"])
    assert res.exit_code == 0
    res = r.invoke(cli, ["config", "set", "notice.template", "{phone}"])
    assert res.exit_code == 5
    res = r.invoke(cli, ["--json", "config", "show"])
    assert '"CC-BY-4.0"' in res.output
    res = r.invoke(cli, ["init"], input="")  # not a TTY → name required
    assert res.exit_code == 5


# --- rev 2: extended notice, verify_url, TDM (FR-3, FR-4, D-12, D-13) ------------------------

ARR = (
    "No part of this work may be reproduced, distributed, modified or used to create "
    "derivative works without prior written permission of the author."
)


def _render(**notice: object) -> object:
    cfg = Config(
        identity=IdentityConfig("Test Author", "author@example.invalid"),
        notice=NoticeConfig(**notice),  # type: ignore[arg-type]
    )
    return render_notice(cfg, Identity.from_config(cfg.identity, include_phone=False), NOW)


def test_golden_extended_default() -> None:
    n = _render()
    assert n.extended == f"© 2026 Test Author. All rights reserved. {ARR}"  # type: ignore[attr-defined]
    assert "Authenticity" not in n.extended and n.tdm_reserved is False  # type: ignore[attr-defined]


def test_golden_extended_verify_url() -> None:
    n = _render(verify_url="https://example.org/keys.json")
    assert n.extended == (  # type: ignore[attr-defined]
        f"© 2026 Test Author. All rights reserved. {ARR} Authenticity can be verified with the "
        "author's public key: https://example.org/keys.json."
    )


def test_golden_extended_tdm_and_cc_and_range() -> None:
    n = _render(tdm_reservation=True)
    assert n.extended.endswith(  # type: ignore[attr-defined]
        f"{ARR} Text and data mining and AI training are not permitted."
    )
    assert n.tdm_reserved is True  # type: ignore[attr-defined]
    cc = _render(license="CC-BY-4.0", year="2024-2026")
    assert cc.extended == (  # type: ignore[attr-defined]
        "© 2024–2026 Test Author. Licensed under CC BY 4.0 "
        "(https://creativecommons.org/licenses/by/4.0/)."
    )
    cfg = Config(
        identity=IdentityConfig("Test Author", "author@example.invalid"),
        notice=NoticeConfig(tdm_reservation=True),
    )
    off = render_notice(
        cfg, Identity.from_config(cfg.identity, include_phone=False), NOW, None, False
    )
    assert off.tdm_reserved is False and "mining" not in off.extended


def test_rev2_validation(home: Path, config: Config) -> None:
    base = to_dict(config)
    for section, key, bad in (
        ("notice", "verify_url", "ftp://x"),
        ("identity", "url", "x.org"),
        ("notice", "year", "2026-2024"),
        ("image", "watermark", "huge"),
        ("image", "tiled_opacity", 2.0),
        ("notice", "tdm_reservation", "y"),
    ):
        d = to_dict(config)
        d[section][key] = bad
        with pytest.raises(ConfigError):
            from_dict(d)
    assert base["notice"]["tdm_reservation"] is False
    p = home / "config.toml"
    save_config(config, p)
    assert set_value("notice.tdm_reservation", "true", p).notice.tdm_reservation is True
    assert (
        set_value("notice.verify_url", "https://e.org/k", p).notice.verify_url == "https://e.org/k"
    )
    assert set_value("image.watermark", "tiled", p).image.watermark == "tiled"
    assert load_config(p).image.tiled_opacity == 0.2


def test_cli_init_rev2_flags(home: Path) -> None:
    from click.testing import CliRunner

    from sign_artifacts.cli import cli

    res = CliRunner().invoke(
        cli,
        [
            "init",
            "--name",
            "Test Author",
            "--email",
            "a@example.invalid",
            "--verify-url",
            "https://example.org/k",
            "--tdm",
        ],
    )
    assert res.exit_code == 0, res.output
    cfg = load_config(home / "config.toml")
    assert cfg.notice.verify_url == "https://example.org/k" and cfg.notice.tdm_reservation
