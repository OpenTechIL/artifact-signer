"""Command-line interface (click). Parsing and output only; logic lives in the library."""

from __future__ import annotations

import functools
import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, NoReturn, TypeVar, cast

import click

from . import __version__, paths
from .config import (
    Config,
    IdentityConfig,
    NoticeConfig,
    load_config,
    save_config,
    set_value,
    to_dict,
)
from .errors import ConfigError, KeyStoreError, PassphraseError, SignArtifactsError
from .formats.base import SignOptions
from .inspect import inspect_file
from .keys import KeyStore, PassphraseSource
from .pipeline import expand_inputs, sign_path
from .textsafe import escape
from .trust import TrustedKey, TrustStore, keys_document, parse_key_source
from .verify import Status, display_status, render_human, summary_line, verify_file

EXIT_OK, EXIT_INVALID, EXIT_USAGE, EXIT_UNSIGNED, EXIT_UNKNOWN_KEY, EXIT_ERROR = 0, 1, 2, 3, 4, 5
_STATUS_EXIT = {
    Status.VALID: EXIT_OK,
    Status.INVALID: EXIT_INVALID,
    Status.UNSIGNED: EXIT_UNSIGNED,
    Status.UNKNOWN_KEY: EXIT_UNKNOWN_KEY,
}
_SEVERITY = [EXIT_ERROR, EXIT_INVALID, EXIT_UNKNOWN_KEY, EXIT_UNSIGNED, EXIT_OK]

F = TypeVar("F", bound=Callable[..., Any])


@dataclass
class State:
    config_path: Path | None
    quiet: bool
    json: bool

    def config(self) -> Config:
        return load_config(self.config_path)

    @property
    def cfg_file(self) -> Path:
        return self.config_path or paths.config_file()


def _now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _err(msg: str) -> None:
    click.echo(f"error: {escape(msg)}", err=True)


def _warn(msg: str) -> None:
    click.echo(f"warning: {escape(msg)}", err=True)


def _fail(msg: str) -> NoReturn:
    _err(msg)
    sys.exit(EXIT_ERROR)


def handle_errors(fn: F) -> F:
    @functools.wraps(fn)
    def wrapper(*a: Any, **kw: Any) -> Any:
        try:
            return fn(*a, **kw)
        except SignArtifactsError as e:
            _fail(str(e))
        except OSError as e:
            _fail(f"{e.filename or ''}: {e.strerror or e}".lstrip(": "))

    return wrapper  # type: ignore[return-value]


def _file_error(f: Path, e: BaseException) -> str:
    """QA-12: '<file>: <message>' without repeating the file name the library already put in."""
    msg = str(e)
    for prefix in (f"{f.name}: ", f"{f}: "):
        if msg.startswith(prefix):
            msg = msg[len(prefix) :]
    return f"{f}: {msg}"


def _emit_json(obj: object) -> None:
    click.echo(json.dumps(obj, indent=2, ensure_ascii=False))


def _state_cb(attr: str) -> Callable[[click.Context, click.Parameter, Any], None]:
    def cb(ctx: click.Context, param: click.Parameter, value: Any) -> None:
        if not value:
            return
        st = ctx.find_object(State)
        if st is None:  # pragma: no cover - the group always creates it
            return
        if attr == "home":
            os.environ[paths.ENV_HOME] = str(value)
        elif attr == "config_path":
            st.config_path = Path(value)
        else:
            setattr(st, attr, True)

    return cb


def common_options(fn: F) -> F:
    """QA-04: the global -q/--json/--home/--config also work after the subcommand."""
    opts = [
        click.option(
            "-q",
            "--quiet",
            "_quiet",
            is_flag=True,
            expose_value=False,
            callback=_state_cb("quiet"),
            help="Less output.",
        ),
        click.option(
            "--json",
            "_json",
            is_flag=True,
            expose_value=False,
            callback=_state_cb("json"),
            help="Machine-readable output on stdout.",
        ),
        click.option(
            "--home",
            "_home",
            type=click.Path(path_type=Path),
            expose_value=False,
            callback=_state_cb("home"),
            is_eager=True,
            help="Config/key directory (same as $SIGN_ARTIFACTS_HOME).",
        ),
        click.option(
            "--config",
            "_config",
            type=click.Path(path_type=Path),
            expose_value=False,
            callback=_state_cb("config_path"),
            is_eager=True,
            help="Config file.",
        ),
    ]
    for o in opts:
        fn = o(fn)
    return fn


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.option(
    "--config",
    "config_path",
    type=click.Path(path_type=Path),
    help="Config file (default: <home>/config.toml).",
)
@click.option(
    "--home",
    type=click.Path(path_type=Path),
    help="Config/key directory (same as $SIGN_ARTIFACTS_HOME).",
)
@click.option("-q", "--quiet", is_flag=True, help="Less output.")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output on stdout.")
@click.version_option(__version__, prog_name="sign-artifacts")
@click.pass_context
def cli(
    ctx: click.Context, config_path: Path | None, home: Path | None, quiet: bool, as_json: bool
) -> None:
    """Mark your artifacts with a copyright notice and an Ed25519 signature, and verify them.

    A VALID signature proves the file is unmodified since it was signed with a given key.
    It does not prove authorship or the creation date. Not legal advice.
    """
    if home is not None:
        os.environ[paths.ENV_HOME] = str(home)
    ctx.obj = State(config_path, quiet, as_json)


# --- init / config ------------------------------------------------------------------------


@cli.command()
@common_options
@click.option("--name")
@click.option("--email")
@click.option("--phone", help="Stored, but only embedded when signing with --include-phone.")
@click.option("--url", help="Rights/contact page (xmpRights:WebStatement, CiUrlWork).")
@click.option("--verify-url", help="Where your public key is published (adds a verify sentence).")
@click.option("--license", "license_id", default="all-rights-reserved", show_default=True)
@click.option("--tdm/--no-tdm", default=False, help="Reserve text/data mining and AI training.")
@click.option("--force", is_flag=True, help="Overwrite an existing config.")
@click.pass_obj
@handle_errors
def init(
    st: State,
    name: str | None,
    email: str | None,
    phone: str | None,
    url: str | None,
    verify_url: str | None,
    license_id: str,
    tdm: bool,
    force: bool,
) -> None:
    """Write config.toml with your identity."""
    path = st.cfg_file
    if path.exists() and not force:
        _fail(f"{path} exists; use --force to overwrite")
    tty = sys.stdin.isatty()
    if not name:
        if not tty:
            _fail("--name is required")
        name = click.prompt("Name")
    if not email:
        if not tty:
            _fail("--email is required")
        email = click.prompt("Email")
    active = None
    if path.exists():
        try:
            active = load_config(path).active_key
        except ConfigError:
            active = None
    cfg = Config(
        identity=IdentityConfig(
            name=name or "", email=email or "", phone=phone or None, url=url or None
        ),
        notice=NoticeConfig(license=license_id, verify_url=verify_url or None, tdm_reservation=tdm),
        active_key=active,
    )
    save_config(cfg, path)
    if not st.quiet:
        click.echo(f"Wrote {path}")
        click.echo("Next: sign-artifacts keygen")


@cli.group("config")
def config_group() -> None:
    """Show or change the configuration."""


@config_group.command("show")
@common_options
@click.option("--reveal", is_flag=True, help="Show the phone number unmasked.")
@click.pass_obj
@handle_errors
def config_show(st: State, reveal: bool) -> None:
    d = to_dict(st.config())
    phone = d["identity"].get("phone")
    if phone and not reveal:
        d["identity"]["phone"] = "***-" + phone[-4:] if len(phone) > 4 else "***"
    if st.json:
        _emit_json(d)
        return
    import tomli_w

    click.echo(tomli_w.dumps(d), nl=False)


@config_group.command("path")
@common_options
@click.pass_obj
def config_path_cmd(st: State) -> None:
    click.echo(str(st.cfg_file))


@config_group.command("set")
@common_options
@click.argument("key")
@click.argument("value")
@click.pass_obj
@handle_errors
def config_set(st: State, key: str, value: str) -> None:
    set_value(key, value, st.cfg_file)
    if not st.quiet:
        click.echo(f"{key} = {value}")


# --- keys ---------------------------------------------------------------------------------


def _new_passphrase(no_passphrase: bool, passphrase_file: Path | None) -> bytes | None:
    if no_passphrase:
        _warn("the private key will be stored UNENCRYPTED (--no-passphrase)")
        return None
    src = PassphraseSource(passphrase_file, allow_prompt=False)
    pw = src.get("new key")
    if pw is None:
        if not sys.stdin.isatty():
            raise PassphraseError(
                "no passphrase source: use --passphrase-file, set "
                "$SIGN_ARTIFACTS_PASSPHRASE, run on a terminal, or pass "
                "--no-passphrase"
            )
        pw = click.prompt("New key passphrase", hide_input=True, confirmation_prompt=True).encode()
    if not pw:
        raise PassphraseError("empty passphrase; use --no-passphrase for an unencrypted key")
    return pw


def _sync_trust(cfg: Config, ks: KeyStore) -> None:
    """Own keys are trusted automatically (keygen/rotate/revoke update trusted_keys.json)."""
    store = TrustStore.load()
    for rec in ks.list():
        store.add(TrustedKey.from_record(rec, cfg.identity.name, cfg.identity.email))
    store.save()


def _comment(cfg: Config) -> str:
    return f"{cfg.identity.name} <{cfg.identity.email}>"


@cli.command()
@common_options
@click.option("--no-passphrase", is_flag=True, help="Store the key unencrypted (not advised).")
@click.option("--force", is_flag=True, help="Rotate: retire the active key and create a new one.")
@click.option(
    "--keep-old-key",
    is_flag=True,
    help="On rotation, keep the retired private key on disk (default: delete it).",
)
@click.option("--passphrase-file", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.pass_obj
@handle_errors
def keygen(
    st: State, no_passphrase: bool, force: bool, keep_old_key: bool, passphrase_file: Path | None
) -> None:
    """Create an Ed25519 signing key (encrypted OpenSSH format)."""
    cfg = st.config()
    ks = KeyStore()
    if cfg.active_key and not force:
        _fail(
            f"an active key exists ({cfg.active_key}); use --force to rotate (the old key is "
            "retired: its public key keeps verifying old files, its private key is deleted "
            "unless --keep-old-key)"
        )
    pw = _new_passphrase(no_passphrase, passphrase_file)
    now = _now()
    old = None
    if cfg.active_key:
        old, rec = ks.rotate(
            cfg.active_key,
            passphrase=pw,
            comment=_comment(cfg),
            now=now,
            keep_old_private=keep_old_key,
        )
    else:
        rec = ks.generate(passphrase=pw, comment=_comment(cfg), now=now)
    save_config(replace(cfg, active_key=rec.key_id), st.cfg_file)
    _sync_trust(cfg, ks)
    if st.json:
        _emit_json(
            {
                "key_id": rec.key_id,
                "fingerprint": rec.fingerprint,
                "retired": old.key_id if old else None,
            }
        )
        return
    if old:
        click.echo(f"Retired {old.key_id} (still verifies files signed before {now:%Y-%m-%d})")
        if keep_old_key:
            _warn(
                f"the retired private key {old.key_id} was kept on disk (--keep-old-key); "
                "anyone who steals it can sign back-dated files"
            )
        else:
            click.echo("  its private key was deleted; the public key stays in your keys.json")
    click.echo(f"Key-Id:      {rec.key_id}")
    click.echo(f"Fingerprint: {rec.fingerprint}")
    if not st.quiet:
        click.echo(
            "Next: sign-artifacts pubkey --format json -o keys.json  "
            "(publish it on your website/GitHub)"
        )


@cli.group("key")
def key_group() -> None:
    """List, revoke or import your own keys."""


@key_group.command("list")
@common_options
@click.pass_obj
@handle_errors
def key_list(st: State) -> None:
    recs = KeyStore().list()
    active = _try_active(st)
    if st.json:
        _emit_json(
            [
                {
                    "key_id": r.key_id,
                    "fingerprint": r.fingerprint,
                    "status": r.status,
                    "active": r.key_id == active,
                }
                for r in recs
            ]
        )
        return
    if not recs:
        click.echo("no keys; run `sign-artifacts keygen`")
    for r in recs:
        mark = "*" if r.key_id == active else " "
        click.echo(
            f"{mark} {r.key_id}  {r.fingerprint}  {r.status}"
            + (f" ({r.reason})" if r.reason else "")
        )


def _try_active(st: State) -> str | None:
    try:
        return st.config().active_key
    except ConfigError:
        return None


@key_group.command("revoke")
@common_options
@click.argument("key_id")
@click.option("--reason", required=True)
@click.pass_obj
@handle_errors
def key_revoke(st: State, key_id: str, reason: str) -> None:
    """Revoke a key (compromise): ALL of its signatures become INVALID."""
    cfg = st.config()
    ks = KeyStore()
    rec = ks.revoke(key_id, reason=reason, now=_now())
    if cfg.active_key == key_id:
        cfg = replace(cfg, active_key=None)
        save_config(cfg, st.cfg_file)
        _warn("the active key was revoked; run `sign-artifacts keygen` for a new one")
    _sync_trust(cfg, ks)
    if not st.quiet:
        click.echo(
            f"Revoked {rec.key_id}. Re-publish your keys.json (export-pubkey --format "
            "json) so verifiers learn about it."
        )


@key_group.command("import")
@common_options
@click.argument("path", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--no-passphrase", is_flag=True)
@click.option("--force", is_flag=True, help="Retire the current active key.")
@click.option(
    "--passphrase-file",
    type=click.Path(path_type=Path, exists=True, dir_okay=False),
    help="Passphrase for storing the imported key.",
)
@click.pass_obj
@handle_errors
def key_import(
    st: State, path: Path, no_passphrase: bool, force: bool, passphrase_file: Path | None
) -> None:
    """Import an Ed25519 OpenSSH private key (e.g. ~/.ssh/id_ed25519)."""
    cfg = st.config()
    if cfg.active_key and not force:
        _fail(f"an active key exists ({cfg.active_key}); use --force to retire it")
    ks = KeyStore()
    src = PassphraseSource(None)  # source key passphrase: env / keyring / prompt
    pw = _new_passphrase(no_passphrase, passphrase_file)
    now = _now()
    rec = ks.import_private(path, src, comment=_comment(cfg), now=now, store_passphrase=pw)
    if cfg.active_key:
        ks.retire(cfg.active_key, now=now)  # deletes the retired private key (review M-4)
    save_config(replace(cfg, active_key=rec.key_id), st.cfg_file)
    _sync_trust(cfg, ks)
    click.echo(f"Imported {rec.key_id}  {rec.fingerprint}")


@cli.command("pubkey")
@common_options
@click.option(
    "--format", "fmt", type=click.Choice(["ssh", "json"]), default="ssh", show_default=True
)
@click.option("--key", "key_id", help="Key id (ssh format; default: the active key).")
@click.option("-o", "--output", type=click.Path(path_type=Path, dir_okay=False))
@click.pass_obj
@handle_errors
def pubkey(st: State, fmt: str, key_id: str | None, output: Path | None) -> None:
    """Export your public key(s) for publishing (alias: export-pubkey).

    The tool only exports; publishing the key is up to you.
    """
    cfg = st.config()
    ks = KeyStore()
    kid = key_id or cfg.active_key
    if fmt == "ssh":
        if not kid:
            _fail("no active key; run `sign-artifacts keygen`")
        rec = ks.get(kid)
        text = rec.openssh_public(_comment(cfg)) + "\n"
        shown = [rec]
    else:
        owner = {"name": cfg.identity.name, "email": cfg.identity.email}
        name, email = cfg.identity.name, cfg.identity.email
        shown = ks.list()
        doc = keys_document([TrustedKey.from_record(r, name, email) for r in shown], owner)
        for k in doc["keys"]:  # the owner block carries name/email for every key
            k.pop("name", None)
            k.pop("email", None)
        text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if output:
        output.write_text(text, encoding="utf-8")
    elif st.json:  # QA-11: machine-readable form
        _emit_json(
            {
                "keys": [
                    {
                        "key_id": r.key_id,
                        "fingerprint": r.fingerprint,
                        "status": r.status,
                        "pubkey": r.openssh_public(_comment(cfg)),
                    }
                    for r in shown
                ],
                "keys_json": json.loads(text) if fmt == "json" else None,
            }
        )
    else:
        click.echo(text, nl=False)
    if st.quiet or st.json:  # QA-11: -q / --json print only the key itself
        return
    # stderr: key id + fingerprint + publishing instructions (D-10)
    if output:
        click.echo(f"Wrote {output}", err=True)
    for rec in shown:
        click.echo(f"Key-Id:      {rec.key_id}  ({rec.status})", err=True)
        click.echo(f"Fingerprint: {rec.fingerprint}", err=True)
    target = str(output) if output else "<file>"
    click.echo(
        "Publish this file and the fingerprint in places you control (README, your website, "
        "e.g. /.well-known/sign-artifacts.pub, GitHub) and note the dates.\n"
        f"Verifiers run: sign-artifacts trust add {target}   or   "
        f"sign-artifacts verify --pubkey {target} FILE",
        err=True,
    )


cli.add_command(
    click.Command(
        name="export-pubkey",
        callback=pubkey.callback,
        params=pubkey.params,
        help="Alias of `pubkey`.",
        short_help="Alias of `pubkey`.",
    )
)


# --- trust --------------------------------------------------------------------------------


@cli.group("trust")
def trust_group() -> None:
    """Manage the keys you trust for verification."""


@trust_group.command("add")
@common_options
@click.argument("source")
@click.option("--name", help="Label for the key owner.")
@click.option(
    "--allow-downgrade",
    is_flag=True,
    help="Allow the import to un-revoke or un-retire a key you already have (dangerous).",
)
@click.pass_obj
@handle_errors
def trust_add(st: State, source: str, name: str | None, allow_downgrade: bool) -> None:
    """SOURCE: a .pub file, a keys.json file, or an 'ssh-ed25519 AAAA...' string.

    A key that is revoked in your trust store stays revoked (unless --allow-downgrade).
    """
    store = TrustStore.load()
    added = parse_key_source(source)
    for k in added:
        for w in store.add(replace(k, name=name) if name else k, allow_downgrade=allow_downgrade):
            _warn(w)
    store.save()
    for k in added:
        if not st.quiet:
            click.echo(f"Trusted {k.key_id}" + (f" ({name or k.name})" if (name or k.name) else ""))


@trust_group.command("list")
@common_options
@click.pass_obj
@handle_errors
def trust_list(st: State) -> None:
    keys = TrustStore.load().keys()
    if st.json:
        _emit_json([k.to_json() for k in keys])
        return
    if not keys:
        click.echo("trust store is empty")
    from .keys import ssh_fingerprint

    for k in keys:
        status = "revoked" if k.revoked else ("retired" if k.valid_to else "active")
        who = f"{k.name or ''} <{k.email or ''}>"
        click.echo(f"{k.key_id}  {ssh_fingerprint(k.public_raw)}  {status}  {who}")


@trust_group.command("remove")
@common_options
@click.argument("key_id")
@click.pass_obj
@handle_errors
def trust_remove(st: State, key_id: str) -> None:
    store = TrustStore.load()
    store.remove(key_id)
    store.save()
    if not st.quiet:
        click.echo(f"Removed {key_id}")


# --- sign ---------------------------------------------------------------------------------


@cli.command()
@common_options
@click.argument("paths", nargs=-1, required=True, type=click.Path(path_type=Path, exists=True))
@click.option(
    "-o",
    "--out",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Output path (single FILE only).",
)
@click.option("--out-dir", type=click.Path(path_type=Path, file_okay=False))
@click.option("--in-place", is_flag=True, help="Overwrite the input file.")
@click.option("--force", is_flag=True, help="Overwrite existing outputs.")
@click.option("-r", "--recursive", is_flag=True, help="Sign supported files inside directories.")
@click.option("--include-phone", is_flag=True, help="Embed your phone number (off by default).")
@click.option("--license", "license_id", help="License id for this run (e.g. CC-BY-4.0).")
@click.option(
    "--tdm/--no-tdm", default=None, help="Reserve text/data mining + AI training (default: config)."
)
@click.option(
    "--watermark",
    type=click.Choice(["corner", "tiled", "none"]),
    help="Image watermark for this run (default: config image.watermark).",
)
@click.option("--no-watermark", is_flag=True, help="Same as --watermark none.")
@click.option("--keep-exif", is_flag=True, help="Keep GPS, serial and owner-name EXIF tags.")
@click.option("--detached", is_flag=True, help="Embed notice+metadata, signature in <out>.sig.")
@click.option("--sidecar-only", is_flag=True, help="Do not modify; write <file>.sig only.")
@click.option("--key", "key_id", help="Signing key id (default: the active key).")
@click.option("--passphrase-file", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--jpeg-quality", type=click.IntRange(1, 100))
@click.option("--no-log", is_flag=True, help="Do not append to the signing log.")
@click.option("--dry-run", is_flag=True, help="Do everything except writing files.")
@click.pass_obj
@handle_errors
def sign(
    st: State,
    paths: tuple[Path, ...],
    out: Path | None,
    out_dir: Path | None,
    in_place: bool,
    force: bool,
    recursive: bool,
    include_phone: bool,
    license_id: str | None,
    tdm: bool | None,
    watermark: str | None,
    no_watermark: bool,
    keep_exif: bool,
    detached: bool,
    sidecar_only: bool,
    key_id: str | None,
    passphrase_file: Path | None,
    jpeg_quality: int | None,
    no_log: bool,
    dry_run: bool,
) -> None:
    """Add the notice + metadata and sign FILE(s). Output: <stem>.signed<ext>.

    Already signed inputs are re-signed: the old signature is replaced and the visible notice
    is not drawn again.
    """
    files = expand_inputs(list(paths), recursive=recursive)
    if out is not None and (len(files) > 1 or any(p.is_dir() for p in paths)):
        raise click.UsageError("-o/--out works with a single FILE; use --out-dir")
    if in_place and (out or out_dir):
        raise click.UsageError("--in-place cannot be combined with -o/--out-dir")
    if detached and sidecar_only:
        raise click.UsageError("--detached and --sidecar-only are exclusive")
    if no_watermark and watermark not in (None, "none"):
        raise click.UsageError("--no-watermark conflicts with --watermark " + str(watermark))
    if not files:
        _fail("no supported files found")
    cfg = st.config()
    kid = key_id or cfg.active_key
    if not kid:
        _fail("no active key; run `sign-artifacts keygen`")
    key_warnings: list[str] = []
    signer = KeyStore().load_signer(kid, PassphraseSource(passphrase_file), key_warnings)
    for w in key_warnings:
        _warn(w)
    try:
        trust = TrustStore.load()
    except KeyStoreError:
        trust = TrustStore()
    wm = "none" if no_watermark else watermark
    opts = SignOptions(
        include_phone=include_phone,
        license=license_id,
        tdm=tdm,
        watermark=cast(Literal["corner", "tiled", "none"] | None, wm),
        keep_exif=keep_exif,
        detached=detached,
        sidecar_only=sidecar_only,
        log=not no_log,
        jpeg_quality=jpeg_quality,
    )
    results: list[dict[str, Any]] = []
    failures = 0
    for f in files:
        try:
            r = sign_path(
                f,
                config=cfg,
                signer=signer,
                options=opts,
                out=out,
                out_dir=out_dir,
                in_place=in_place,
                force=force,
                dry_run=dry_run,
                now=_now(),
                trust=trust,
            )
        except SignArtifactsError as e:
            failures += 1
            _err(_file_error(f, e))
            results.append({"input": str(f), "ok": False, "error": escape(str(e)), "warnings": []})
            continue
        prev = r.result.previous
        for w in r.result.warnings:
            if prev is not None and "(previous signature:" in w and not (st.quiet or st.json):
                continue  # already shown on the result line
            _warn(w)
        results.append(
            {
                "input": str(f),
                "ok": True,
                "output": str(r.output) if r.output else None,
                "sidecar": str(r.sidecar) if r.sidecar else None,
                "format": r.result.format,
                "key_id": r.result.statement.key_id,
                "content_hash": r.result.statement.content_hash,
                "resigned": r.result.resigned,
                "previous_status": str(prev.status) if prev else None,
                "warnings": [escape(w) for w in r.result.warnings],
                "dry_run": dry_run,
            }
        )
        if not st.json and not st.quiet:
            target = r.output or r.sidecar
            extra = f" + {r.sidecar.name}" if r.output and r.sidecar else ""
            verb = "re-signed" if r.result.resigned else "signed"
            prefix = ("would re-sign" if r.result.resigned else "would sign") if dry_run else verb
            line = escape(f"{prefix}  {f} -> {target}{extra}")
            if prev is not None:
                line += f"  (previous signature: {display_status(prev)})"
            click.echo(line)
    if st.json:  # QA-11: one object for one file, like verify
        _emit_json(results[0] if len(files) == 1 else results)
    elif len(files) > 1 and not st.quiet:
        click.echo(f"{len(files) - failures} signed, {failures} failed")
    if failures:
        sys.exit(EXIT_ERROR)


# --- verify -------------------------------------------------------------------------------


@cli.command()
@common_options
@click.argument(
    "files", nargs=-1, required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False)
)
@click.option(
    "--pubkey",
    "pubkeys",
    multiple=True,
    help="Trust ONLY this key (.pub, keys.json or 'ssh-ed25519 ...'); repeatable.",
)
@click.option(
    "--trusted-keys",
    type=click.Path(path_type=Path, exists=True, dir_okay=False),
    help="Use this trusted_keys.json instead of the local one.",
)
@click.option(
    "--sig",
    "sig_path",
    type=click.Path(path_type=Path, exists=True, dir_okay=False),
    help="Detached signature file (single FILE only).",
)
@click.pass_obj
def verify(
    st: State,
    files: tuple[Path, ...],
    pubkeys: tuple[str, ...],
    trusted_keys: Path | None,
    sig_path: Path | None,
) -> None:
    """Verify FILE(s) against your trusted keys (never the key embedded in the file).

    Exit: 0 VALID, 1 INVALID, 3 UNSIGNED, 4 UNTRUSTED KEY, 5 error.
    """
    if sig_path and len(files) > 1:
        raise click.UsageError("--sig works with a single FILE")
    try:
        trust = TrustStore.from_pubkeys(pubkeys) if pubkeys else TrustStore.load(trusted_keys)
    except SignArtifactsError as e:
        _fail(str(e))
    codes: list[int] = []
    out_json: list[dict[str, object]] = []
    for f in files:
        try:
            r = verify_file(f, trust=trust, sig_path=sig_path)
        except (SignArtifactsError, OSError) as e:
            codes.append(EXIT_ERROR)
            _err(_file_error(f, e))
            out_json.append({"file": str(f), "status": "ERROR", "detail": escape(str(e))})
            continue
        except Exception as e:  # QA-03: a parser crash must never look like INVALID (exit 1)
            codes.append(EXIT_ERROR)
            _err(f"{f}: cannot read file ({type(e).__name__}: {e})")
            out_json.append({"file": str(f), "status": "ERROR", "detail": escape(str(e))})
            continue
        codes.append(_STATUS_EXIT[r.status])
        for w in r.warnings:
            _warn(f"{f}: {w}")
        if st.json:
            out_json.append(r.to_json())
            continue
        lines = render_human(r)
        click.echo(summary_line(r) if st.quiet else "\n".join(lines))
    if st.json:
        _emit_json(out_json[0] if len(files) == 1 else out_json)
    code = next((c for c in _SEVERITY if c in codes), EXIT_OK)
    sys.exit(code)


@cli.command("inspect")
@common_options
@click.argument(
    "files", nargs=-1, required=True, type=click.Path(path_type=Path, exists=True, dir_okay=False)
)
@click.pass_obj
@handle_errors
def inspect_cmd(st: State, files: tuple[Path, ...]) -> None:
    """Show the notice, metadata and claimed signature data without verifying."""
    try:
        trust = TrustStore.load()
    except KeyStoreError:
        trust = TrustStore()
    reports = []
    failed = False
    for f in files:
        try:
            rep = inspect_file(f, trust=trust)
        except (SignArtifactsError, OSError) as e:
            failed = True
            _err(_file_error(f, e))
            reports.append({"path": str(f), "error": escape(str(e))})
            continue
        if st.json:
            reports.append(rep.to_json())
        else:
            if len(files) > 1:
                click.echo("")
            click.echo(rep.render())
    if st.json:
        _emit_json(reports[0] if len(files) == 1 else reports)
    if failed:
        sys.exit(EXIT_ERROR)


def main() -> None:
    try:
        cli(prog_name="sign-artifacts")
    except Exception as e:  # pragma: no cover - last resort: never exit 1 (= INVALID) on a crash
        click.echo(f"error: internal error: {type(e).__name__}: {escape(str(e))}", err=True)
        sys.exit(EXIT_ERROR)
