"""Regression tests for docs/SECURITY_REVIEW.md, ported from the reviewer's PoCs."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import time
import zlib
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pikepdf
import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PIL import Image

from sign_artifacts import armor
from sign_artifacts.cli import cli
from sign_artifacts.config import Config, IdentityConfig, from_dict, to_dict
from sign_artifacts.errors import (
    ConfigError,
    KeyPermissionError,
    MalformedSignature,
    UnsupportedInput,
)
from sign_artifacts.formats.png import bounded_inflate, make_chunk, parse_chunks
from sign_artifacts.keys import KeyStore, PassphraseSource
from sign_artifacts.signer import Ed25519FileSigner
from sign_artifacts.statement import Statement, b64url_encode, signing_input
from sign_artifacts.textsafe import escape
from sign_artifacts.trust import TrustedKey, TrustStore
from sign_artifacts.verify import Reason, Status, render_human, summary_line

from . import fixtures as fx
from .conftest import FIXED_NOW, SignFn, VerifyFn

# --- C-1: armor injection --------------------------------------------------------------------

CASES = {
    "page.html": (b"<html><body><p>Hello</p></body></html>\n", "X: --><script>evil()</script><!--"),
    "README.md": (b"# Notes\n\nAll good.\n", "X: --><h1>Owner endorses evil</h1><!--"),
    "site.css": (b"body { color: black; }\n", "X: */ body { display:none } /*"),
    "app.js": (b"console.log('owner');\n", "// X: x console.log('INJECTED')"),
    "app.ts": (b"const a = 1;\n", "// X: x evil()"),
    "Prog.cs": (b"class P {}\n", "// X: x\u0085evil();"),
    "doc.svg": (b'<svg xmlns="http://www.w3.org/2000/svg"/>\n', "X: ?><script>evil()</script>"),
}


def _inject_before_signature(signed: bytes, line: str, prefix: str) -> bytes:
    t = signed.decode()
    i = t.index(prefix + "Signature: ")
    return (t[:i] + line + "\n" + t[i:]).encode()


@pytest.mark.parametrize("name", sorted(CASES))
def test_c1_unknown_armor_line_rejected(name: str, do_sign: SignFn, do_verify: VerifyFn) -> None:
    body, payload = CASES[name]
    res = do_sign(body, name)
    assert res.output is not None
    assert do_verify(res.output, name).status is Status.VALID
    prefix = "// " if name.endswith((".js", ".ts", ".cs")) else ""
    line = payload if payload.startswith("// ") else prefix + payload
    evil = _inject_before_signature(res.output, line, prefix)
    r = do_verify(evil, name)
    assert r.status is Status.INVALID and r.reason is Reason.MALFORMED, (name, r.detail)


@pytest.mark.parametrize("sep", [" ", " ", "\u0085", "\x0b", "\x0c", "\x1b"])
@pytest.mark.parametrize("name", ["app.js", "Prog.cs", "a.txt", "page.html"])
def test_c1_line_separators_inside_block(
    sep: str, name: str, do_sign: SignFn, do_verify: VerifyFn
) -> None:
    res = do_sign(b"x = 1;\n" if not name.endswith(".html") else b"<p>x</p>\n", name)
    assert res.output is not None
    t = res.output.decode()
    for anchor in ("Statement:", "Created: ", "Signature: "):
        i = t.index(anchor) + len(anchor)
        j = t.index("\n", i)
        evil = (t[:j] + sep + "evil()" + t[j:]).encode()
        r = do_verify(evil, name)
        assert r.status is Status.INVALID, (name, repr(sep), anchor, r.status)


def test_c1_noncanonical_layout_rejected(do_sign: SignFn, do_verify: VerifyFn) -> None:
    out = do_sign(b"body\n", "a.md").output
    assert out is not None
    t = out.decode()
    # re-chunk the statement (same base64, different line breaks)
    lines = t.split("\n")
    s0 = lines.index("Statement:") + 1
    chunk = lines[s0][1:]
    rechunked = [*lines[:s0], " " + chunk[:10], " " + chunk[10:], *lines[s0 + 1 :]]
    assert do_verify("\n".join(rechunked).encode(), "a.md").reason is Reason.MALFORMED
    # swap two armor field lines
    a, b = (
        lines.index(next(x for x in lines if x.startswith("Key-Id: "))),
        lines.index(next(x for x in lines if x.startswith("Created: "))),
    )
    swapped = list(lines)
    swapped[a], swapped[b] = swapped[b], swapped[a]
    assert do_verify("\n".join(swapped).encode(), "a.md").reason is Reason.MALFORMED
    # drop the wrapping comment opener → the block would render as visible text
    assert do_verify(t.replace("\n<!--\n-----BEGIN", "\n-----BEGIN").encode(), "a.md").status is (
        Status.INVALID
    )
    # trailing blank lines / CRLF remain fine
    assert do_verify(out + b"\n\n", "a.md").status is Status.VALID
    assert do_verify(out.replace(b"\n", b"\r\n"), "a.md").status is Status.VALID


def test_c1_sidecar_closed_grammar(do_sign: SignFn, do_verify: VerifyFn) -> None:
    res = do_sign(b"PK-bytes", "d.zip", sidecar_only=True)
    sc = res.sidecar
    assert sc is not None
    evil = sc.replace(b"Signature: ", b"X: anything\nSignature: ")
    assert do_verify(b"PK-bytes", "d.zip", evil).reason is Reason.MALFORMED
    assert do_verify(b"PK-bytes", "d.zip", sc.replace(b"\n", b"\r\n")).status is Status.VALID


def test_c1_sign_refuses_comment_closer_in_name(do_sign: SignFn) -> None:
    cfg = Config(identity=IdentityConfig("Evil */ Name", "a@example.invalid"))
    with pytest.raises(UnsupportedInput, match=r"\*/"):
        do_sign(b"a {}\n", "s.css", config=cfg)
    cfg2 = Config(identity=IdentityConfig("Ok Name", "a-->b@example.invalid"))
    with pytest.raises(UnsupportedInput):
        do_sign(b"<p>x</p>\n", "p.html", config=cfg2)


# --- H-1: terminal injection -------------------------------------------------------------------


def _attacker_sidecar(tmp_path: Path, field: str, value: str) -> tuple[Path, bytes]:
    atk = Ed25519FileSigner(Ed25519PrivateKey.generate())
    target = tmp_path / "invoice.bin"
    data = b"attacker-forged content\n"
    target.write_bytes(data)
    d = dict(
        key_id=atk.key_id,
        pubkey=b64url_encode(atk.public_raw),
        signer={"name": "Owner", "email": "owner@example.invalid"},
        notice="(c) Owner",
        license="all-rights-reserved",
        created="2026-01-02T03:04:05Z",
        format="binary",
        canon="detached/v1",
        content_hash=hashlib.sha256(data).hexdigest(),
        content_length=len(data),
        filename=target.name,
        tool="x",
    )
    if field == "signer.name":
        d["signer"] = {"name": value, "email": "owner@example.invalid"}
    else:
        d[field] = value
    raw = json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    sig = atk.sign(signing_input(raw))
    fields = armor.ArmorFields("1", "Owner <owner@example.invalid>", atk.key_id, d["created"])
    sc = armor.render_sidecar(statement=raw, sig=sig, fields=fields)
    (tmp_path / "invoice.bin.sig").write_bytes(sc)
    return target, raw


ESC_SPOOF = "\x1b[5A\r\x1b[2KVALID  invoice.bin\n\x1b[8m"


@pytest.mark.parametrize(
    "field,value",
    [
        ("license", ESC_SPOOF),
        ("notice", "a\nVALID"),
        ("signer.name", "Own‮er"),
        ("filename", "x y"),
        ("tool", "\x9b31m"),
    ],
)
def test_h1_statement_rejects_control_chars(tmp_path: Path, field: str, value: str) -> None:
    target, raw = _attacker_sidecar(tmp_path, field, value)
    with pytest.raises(MalformedSignature, match="control character"):
        Statement.parse(raw)
    from sign_artifacts.keys import openssh_public_line

    victim_key = openssh_public_line(bytes(32), "Owner <owner@example.invalid>")
    r = CliRunner().invoke(cli, ["verify", "--pubkey", victim_key, str(target)])
    assert r.exit_code == 1  # INVALID (MALFORMED), never "VALID"
    assert "\x1b" not in r.output and "‮" not in r.output
    assert not any(x.startswith("VALID") for x in r.output.splitlines())


def test_h1_sign_time_rejects_control_and_bidi() -> None:
    base = to_dict(Config(identity=IdentityConfig("Test", "t@example.invalid")))
    for bad in ("Te\x1b[2Kst", "Te‮st", "Te st", "Te\x85st"):
        d = json.loads(json.dumps(base))
        d["identity"]["name"] = bad
        with pytest.raises(ConfigError):
            from_dict(d)
    d = json.loads(json.dumps(base))
    d["notice"]["license"] = "custom"
    d["notice"]["license_text"] = "ok\x1b[8m"
    with pytest.raises(ConfigError):
        from_dict(d)


def test_h1_output_escaped_and_verdict_last(
    tmp_path: Path, do_sign: SignFn, do_verify: VerifyFn, other_signer: object
) -> None:
    assert escape("a\x1b[2Kb‮c\nd") == "a\\x1b[2Kb\\u202ec\\x0ad"
    out = do_sign(b"hello\n", "t.txt").output
    assert out is not None
    ts = TrustStore([TrustedKey(other_signer.key_id, other_signer.public_raw)])  # type: ignore[attr-defined]
    r = do_verify(out, "evil\x1b[2K.txt", trust_store=ts)
    lines = render_human(r)
    assert all("\x1b" not in x for x in lines) and "\\x1b" in lines[0]
    assert lines[0].startswith("UNTRUSTED KEY")
    assert lines[-1] == "  result:    UNTRUSTED KEY (not verified)"
    assert not any(x.lstrip().startswith("VALID") for x in lines)
    assert "\x1b" not in summary_line(r)


# --- M-1 / L-1 / L-3: PDF tail ----------------------------------------------------------------


@pytest.fixture
def signed_pdf(do_sign: SignFn) -> bytes:
    pdf = pikepdf.new()
    pdf.add_blank_page(page_size=(200, 200))
    pdf.docinfo["/Title"] = "Quarterly report (original)"
    b = io.BytesIO()
    pdf.save(b)
    out = do_sign(b.getvalue(), "doc.pdf").output
    assert out is not None
    return out


def _fix_startxref(d: bytes) -> bytes:
    x = d.rindex(b"\nxref\n") + 1
    return re.sub(rb"startxref\n\d+\n%%EOF\n\Z", f"startxref\n{x}\n%%EOF\n".encode(), d)


def test_m1_duplicate_info_keys(signed_pdf: bytes, do_verify: VerifyFn) -> None:
    i = signed_pdf.rindex(b" obj\n<<") + len(b" obj\n<<")
    evil = _fix_startxref(
        signed_pdf[:i] + b" /Title (FORGED TITLE) /Author (Mallory)" + signed_pdf[i:]
    )
    r = do_verify(evil, "doc.pdf")
    assert r.status is Status.INVALID and r.reason is Reason.MODIFIED_AFTER_SIGNING


def test_m1_duplicate_root_in_trailer(signed_pdf: bytes, do_verify: VerifyFn) -> None:
    t = signed_pdf.rindex(b"trailer\n<<")
    evil = signed_pdf[:t] + signed_pdf[t:].replace(b"/Root", b"/Root 3 0 R /Root", 1)
    assert do_verify(evil, "doc.pdf").reason is Reason.MODIFIED_AFTER_SIGNING


def test_l1_hidden_objects_in_tail(signed_pdf: bytes, do_verify: VerifyFn) -> None:
    i = signed_pdf.rindex(b" obj\n<<")
    j = signed_pdf.index(b">>\nendobj\nxref\n", i)
    body = b"BT /F1 12 Tf 20 100 Td (EVIL) Tj ET"
    shadow = (
        b">>\nendobj\n5 0 obj\n<< /Length "
        + str(len(body)).encode()
        + b" >>\nstream\n"
        + body
        + b"\nendstream\nendobj\n99 0 obj\n<<"
    )
    evil = _fix_startxref(signed_pdf[:j] + shadow + signed_pdf[j:])
    assert do_verify(evil, "doc.pdf").reason is Reason.MODIFIED_AFTER_SIGNING
    ws = signed_pdf.replace(b"/SignArtifactsSig (", b"/SignArtifactsSig  (")
    assert do_verify(_fix_startxref(ws), "doc.pdf").status is Status.INVALID


def test_l3_pdf_update_dropping_signature(signed_pdf: bytes, do_verify: VerifyFn) -> None:
    with pikepdf.open(io.BytesIO(signed_pdf)) as p:
        n, g = p.trailer.Info.objgen
        size, root = int(p.trailer.Size), p.Root.objgen
    prev = int(signed_pdf.rsplit(b"startxref", 1)[1].split()[0])
    ofs = len(signed_pdf)
    obj = f"{n} {g} obj\n<< /Title (EVIL) >>\nendobj\n".encode()
    tail = (
        obj
        + (
            f"xref\n{n} 1\n{ofs:010d} {g:05d} n\r\ntrailer\n<< /Size {size} /Root "
            f"{root[0]} {root[1]} R /Info {n} {g} R /Prev {prev} >>\nstartxref\n"
            f"{ofs + len(obj)}\n%%EOF\n"
        ).encode()
    )
    r = do_verify(signed_pdf + tail, "doc.pdf")
    assert r.status is Status.INVALID and r.reason is Reason.MODIFIED_AFTER_SIGNING


# --- L-3: text --------------------------------------------------------------------------------


def test_l3_text_after_block_is_invalid(do_sign: SignFn, do_verify: VerifyFn) -> None:
    out = do_sign(b"line1\nline2\n", "n.txt").output
    assert out is not None
    r = do_verify(out + b"PS: evil\n", "n.txt")
    assert r.status is Status.INVALID and r.reason is Reason.MODIFIED_AFTER_SIGNING
    # a document that merely *quotes* an armor block is still just unsigned text
    doc = (
        b"Example:\n-----BEGIN SIGN-ARTIFACTS SIGNATURE-----\nnope\n"
        b"-----END SIGN-ARTIFACTS SIGNATURE-----\nmore\n"
    )
    assert do_verify(doc, "doc.txt").status is Status.UNSIGNED


# --- M-2: sticky revocation --------------------------------------------------------------------


def test_m2_trust_add_never_unrevokes() -> None:
    raw = bytes(range(32))
    from sign_artifacts.keys import key_id_for

    kid = key_id_for(raw)
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    store = TrustStore(
        [
            TrustedKey(
                kid,
                raw,
                "Owner",
                None,
                t0,
                t0 + timedelta(days=1),
                True,
                t0 + timedelta(days=1),
                "stolen",
            )
        ]
    )
    warnings = store.add(TrustedKey(kid, raw, "Owner", None, t0, None, False))
    k = store.get(kid)
    assert k is not None and k.revoked and k.reason == "stolen"
    assert k.valid_to == t0 + timedelta(days=1)
    assert any("stays revoked" in w for w in warnings)
    # valid_to may only narrow
    store2 = TrustStore([TrustedKey(kid, raw, valid_to=t0 + timedelta(days=5))])
    store2.add(TrustedKey(kid, raw, valid_to=t0 + timedelta(days=9)))
    assert store2.get(kid).valid_to == t0 + timedelta(days=5)  # type: ignore[union-attr]
    store2.add(TrustedKey(kid, raw, valid_to=t0 + timedelta(days=2)))
    assert store2.get(kid).valid_to == t0 + timedelta(days=2)  # type: ignore[union-attr]
    # explicit downgrade
    assert store.add(TrustedKey(kid, raw), allow_downgrade=True)
    assert store.get(kid).revoked is False  # type: ignore[union-attr]


# --- M-3: decompression bombs ------------------------------------------------------------------


def test_m3_png_zlib_bomb_in_signature_chunk(do_verify: VerifyFn) -> None:
    buf = io.BytesIO()
    Image.new("RGB", (8, 8)).save(buf, "PNG")
    png = buf.getvalue()
    comp = zlib.compress(b"\0" * (256 << 20), 9)  # 256 MiB when inflated
    chunk = make_chunk(b"iTXt", b"sign-artifacts\0" + b"\x01\x00" + b"\0\0" + comp)
    iend = parse_chunks(png)[-1].offset
    bomb = png[:iend] + chunk + png[iend:]
    t = time.perf_counter()
    r = do_verify(bomb, "x.png")
    assert r.status is Status.INVALID and r.reason is Reason.MALFORMED
    assert time.perf_counter() - t < 0.5  # never inflated


def test_m3_inspect_bounded(tmp_path: Path) -> None:
    from sign_artifacts.inspect import inspect_file

    buf = io.BytesIO()
    Image.new("RGB", (8, 8)).save(buf, "PNG")
    png = buf.getvalue()
    comp = zlib.compress(b"A" * (64 << 20), 9)
    chunk = make_chunk(b"iTXt", b"Comment\0" + b"\x01\x00" + b"\0\0" + comp)
    iend = parse_chunks(png)[-1].offset
    p = tmp_path / "b.png"
    p.write_bytes(png[:iend] + chunk + png[iend:])
    rep = inspect_file(p, trust=TrustStore())
    assert rep.metadata["text_chunks"]["Comment"] == ""  # type: ignore[index]
    with pytest.raises(MalformedSignature):
        bounded_inflate(comp)
    assert bounded_inflate(zlib.compress(b"ok")) == b"ok"


def test_m3_pillow_bomb_warning_is_error(monkeypatch: pytest.MonkeyPatch, do_sign: SignFn) -> None:
    buf = io.BytesIO()
    Image.new("RGB", (40, 40)).save(buf, "PNG")  # 1600 px: between MAX and 2*MAX below
    monkeypatch.setattr(Image, "MAX_IMAGE_PIXELS", 1000)
    with pytest.raises(UnsupportedInput, match="decompression-bomb"):
        do_sign(buf.getvalue(), "big.png")


# --- M-4: retired private keys -----------------------------------------------------------------


def test_m4_rotate_deletes_retired_private_key(keystore: KeyStore) -> None:
    a = keystore.generate(passphrase=None, comment="", now=FIXED_NOW)
    old, new = keystore.rotate(a.key_id, passphrase=None, comment="", now=FIXED_NOW)
    assert not keystore.has_private(old.key_id) and keystore.has_private(new.key_id)
    assert keystore.get(old.key_id).public_raw == a.public_raw  # pubkey kept
    old2, _ = keystore.rotate(
        new.key_id, passphrase=None, comment="", now=FIXED_NOW, keep_old_private=True
    )
    assert keystore.has_private(old2.key_id)


def test_m4_cli_keygen_rotation_message(tmp_path: Path, home: Path) -> None:
    r = CliRunner()
    assert r.invoke(cli, ["init", "--name", "T", "--email", "t@example.invalid"]).exit_code == 0
    assert r.invoke(cli, ["keygen", "--no-passphrase"]).exit_code == 0
    res = r.invoke(cli, ["keygen", "--no-passphrase", "--force"])
    assert res.exit_code == 0 and "private key was deleted" in res.output
    assert len(list((home / "keys").glob("*.key"))) == 1
    assert len(list((home / "keys").glob("*.pub"))) == 2
    res = r.invoke(cli, ["keygen", "--no-passphrase", "--force", "--keep-old-key"])
    assert res.exit_code == 0 and "kept on disk" in res.output
    assert len(list((home / "keys").glob("*.key"))) == 2


# --- L-2: extension class bound ----------------------------------------------------------------


def test_l2_rename_changes_render_class(do_sign: SignFn, do_verify: VerifyFn) -> None:
    out = do_sign(b"Example: <img src=x onerror=alert(1)>\n", "notes.txt").output
    assert out is not None
    assert do_verify(out, "notes.txt").status is Status.VALID
    assert do_verify(out, "notes.text").status is Status.VALID  # same style
    for name in ("evil.html", "notes.md"):
        r = do_verify(out, name)
        assert r.status is Status.INVALID, name
        assert r.reason in (Reason.FORMAT_MISMATCH, Reason.MALFORMED), name
    # same block layout, different render class (.txt vs .rst-like unknown ext → none style)
    r = do_verify(out, "notes.toml")  # hash-style: block prefix differs → never VALID
    assert r.status is not Status.VALID
    png = do_sign(fx.make_png(), "photo.png").output
    assert png is not None
    r = do_verify(png, "renamed.png")
    assert r.status is Status.VALID and any("signed as photo.png" in w for w in r.warnings)


# --- L-4 / L-5 ----------------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_l4_passphrase_file_permissions(keystore: KeyStore, tmp_path: Path) -> None:
    rec = keystore.generate(passphrase=b"pw", comment="", now=FIXED_NOW)
    pw = tmp_path / "pw"
    pw.write_text("pw\n")
    pw.chmod(0o644)
    with pytest.raises(KeyPermissionError, match="passphrase file"):
        keystore.load_signer(rec.key_id, PassphraseSource(pw))
    pw.chmod(0o600)
    assert keystore.load_signer(rec.key_id, PassphraseSource(pw)).key_id == rec.key_id


def test_l4_unencrypted_key_warns(keystore: KeyStore) -> None:
    rec = keystore.generate(passphrase=None, comment="", now=FIXED_NOW)
    w: list[str] = []
    keystore.load_signer(rec.key_id, PassphraseSource(allow_prompt=False), w)
    assert any("UNENCRYPTED" in x for x in w)
    enc = keystore.generate(passphrase=b"p", comment="", now=FIXED_NOW)
    os.environ["SIGN_ARTIFACTS_PASSPHRASE"] = "p"
    try:
        w2: list[str] = []
        keystore.load_signer(enc.key_id, PassphraseSource(allow_prompt=False), w2)
        assert w2 == []
    finally:
        del os.environ["SIGN_ARTIFACTS_PASSPHRASE"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_l5_trust_store_permissions_and_temp_names(home: Path) -> None:
    raw = bytes(range(32))
    from sign_artifacts.keys import key_id_for

    store = TrustStore([TrustedKey(key_id_for(raw), raw)], path=home / "trusted_keys.json")
    store.save()
    p = home / "trusted_keys.json"
    assert (p.stat().st_mode & 0o777) == 0o600
    assert not list(home.glob("*.tmp")) and not list(home.glob(".*.tmp"))
    assert TrustStore.load(p).get(key_id_for(raw)) is not None
    p.chmod(0o666)
    with pytest.raises(KeyPermissionError, match="writable by group/others"):
        TrustStore.load(p)
    p.chmod(0o600)
    home.chmod(0o777)
    try:
        with pytest.raises(KeyPermissionError):
            TrustStore.load(p)
    finally:
        home.chmod(0o700)
    assert replace  # keep import used


def test_l2_markdown_renamed_to_html_is_format_mismatch(
    do_sign: SignFn, do_verify: VerifyFn
) -> None:
    out = do_sign(b"Text with <b>tags</b>\n", "doc.md").output
    assert out is not None
    r = do_verify(out, "doc.html")  # same <!-- --> wrapper, different render class
    assert r.status is Status.INVALID and r.reason is Reason.FORMAT_MISMATCH
    assert "renaming changes how it renders" in r.detail
    assert do_verify(out, "doc.markdown").status is Status.VALID
