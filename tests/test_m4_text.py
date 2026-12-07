"""M4: text / Markdown handler, text/v1 canon, tamper matrix."""

from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as hs

from sign_artifacts.errors import MalformedSignature, MultipleSignatures
from sign_artifacts.formats.comment_styles import MARKDOWN, NONE
from sign_artifacts.formats.text import canon
from sign_artifacts.statement import decode_token
from sign_artifacts.trust import TrustedKey, TrustStore
from sign_artifacts.verify import Reason, Status

from .conftest import SignFn, VerifyFn

TEXT_CASES: dict[str, tuple[str, bytes]] = {
    "lf": ("a.txt", b"line one\nline two\n"),
    "crlf": ("a.txt", b"line one\r\nline two\r\n"),
    "no_final_newline": ("a.txt", b"line one\nline two"),
    "bom": ("a.txt", b"\xef\xbb\xbfwith bom\n"),
    "md": ("n.md", b"# Title\n\nSome *markdown*.\n"),
    "front_matter": ("n.md", b"---\ntitle: x\n---\n# Body\n"),
    "hebrew": ("h.txt", "שלום עולם\nזכויות יוצרים\n".encode()),
    "fake_begin": (
        "f.txt",
        b"intro\n-----BEGIN SIGN-ARTIFACTS SIGNATURE-----\nnot a sig\n"
        b"-----END SIGN-ARTIFACTS SIGNATURE-----\nmore text\n",
    ),
    "empty": ("e.txt", b""),
    "markdown_ext": ("n.markdown", b"text\n"),
}


@pytest.mark.parametrize("case", list(TEXT_CASES))
def test_roundtrip(case: str, do_sign: SignFn, do_verify: VerifyFn) -> None:
    name, data = TEXT_CASES[case]
    res = do_sign(data, name)
    assert res.output is not None
    r = do_verify(res.output, name)
    assert r.status is Status.VALID, r.detail
    out = res.output.decode("utf-8")
    assert "© 2026 Test Author. All rights reserved." in out
    assert out.count("-----BEGIN SIGN-ARTIFACTS SIGNATURE-----") == 1 + (case == "fake_begin")
    # Original content is preserved (normalised for the added EOL at the end).
    body = data.decode("utf-8").removeprefix("﻿")
    for line in body.splitlines():
        assert line in out
    if b"\r\n" in data:
        assert "\n" not in out.replace("\r\n", "")
    else:
        assert "\r" not in out
    if data.startswith(b"\xef\xbb\xbf"):
        assert res.output.startswith(b"\xef\xbb\xbf")


def test_header_placement_shebang_and_coding(do_sign: SignFn, do_verify: VerifyFn) -> None:
    src = b"#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\nprint('hi')\n"
    res = do_sign(src, "s.py")
    assert res.output is not None
    lines = res.output.decode().split("\n")
    assert lines[0] == "#!/usr/bin/env python3"
    assert lines[1] == "# -*- coding: utf-8 -*-"
    assert lines[2] == "# © 2026 Test Author. All rights reserved. No part of this work may be"
    assert lines[3].startswith("# reproduced, distributed")
    assert lines[4] == "# prior written permission of the author."
    assert lines[5] == "# Contact: author@example.invalid"
    assert lines[6].startswith("# Signed with sign-artifacts (key ed25519:")
    assert lines[7] == "" and lines[8] == "print('hi')"
    assert all(len(x) <= 78 for x in lines[2:5])
    assert "# -----BEGIN SIGN-ARTIFACTS SIGNATURE-----" in lines
    assert do_verify(res.output, "s.py").status is Status.VALID


def test_markdown_front_matter_and_visible_header(do_sign: SignFn) -> None:
    res = do_sign(TEXT_CASES["front_matter"][1], "n.md")
    assert res.output is not None
    lines = res.output.decode().split("\n")
    assert lines[:3] == ["---", "title: x", "---"]
    assert lines[3].startswith("© 2026 Test Author. All rights reserved. No part of this work")
    assert "author. Contact: <author@example.invalid> Signed with sign-artifacts" in lines[3]
    assert lines[4] == ""
    assert "<!--" in lines and "-->" in lines


def test_plain_txt_golden(do_sign: SignFn, signer: object) -> None:
    res = do_sign(b"body\n", "a.txt")
    assert res.output is not None
    text = res.output.decode()
    kid = signer.key_id  # type: ignore[attr-defined]
    head = (
        "© 2026 Test Author. All rights reserved. No part of this work may be\n"
        "reproduced, distributed, modified or used to create derivative works without\n"
        "prior written permission of the author.\n"
        "Contact: author@example.invalid\n"
        f"Signed with sign-artifacts (key {kid}); signature block at end of file.\n"
        "\nbody\n\n-----BEGIN SIGN-ARTIFACTS SIGNATURE-----\nVersion: 1\n"
        "Signer: Test Author <author@example.invalid>\n"
        f"Key-Id: {kid}\nCreated: 2026-01-02T03:04:05Z\nStatement:\n "
    )
    assert text.startswith(head)
    assert text.endswith("-----END SIGN-ARTIFACTS SIGNATURE-----\n")


def test_canon_invariants() -> None:
    b = b"header\n\nbody\n"
    footer = (
        b"\n-----BEGIN SIGN-ARTIFACTS SIGNATURE-----\nx\n-----END SIGN-ARTIFACTS SIGNATURE-----\n"
    )
    assert canon(b, NONE) == canon(b + footer, NONE) == b"header\n\nbody\n"
    assert canon(b.replace(b"\n", b"\r\n"), NONE) == canon(b, NONE)
    assert canon(b"\xef\xbb\xbf" + b, NONE) == canon(b, NONE)
    assert canon(b"", NONE) == b"" == canon(b"\n\n", NONE)
    with pytest.raises(MalformedSignature):
        canon(b"x\n-----BEGIN SIGN-ARTIFACTS SIGNATURE-----\nno end\n", NONE)
    with pytest.raises(MultipleSignatures):
        canon(b + footer + footer, NONE)
    md = (
        b"x\n\n<!--\n-----BEGIN SIGN-ARTIFACTS SIGNATURE-----\ny\n"
        b"-----END SIGN-ARTIFACTS SIGNATURE-----\n-->\n"
    )
    assert canon(md, MARKDOWN) == b"x\n"


@settings(
    max_examples=60, suppress_health_check=[HealthCheck.function_scoped_fixture], deadline=None
)
@given(
    t=hs.text(
        alphabet=hs.characters(blacklist_categories=("Cs",), blacklist_characters="\x00\r"),
        max_size=200,
    )
)
def test_property_canon_stable_under_eol_and_bom(
    t: str, do_sign: SignFn, do_verify: VerifyFn
) -> None:
    res = do_sign(t.encode("utf-8"), "p.txt")
    assert res.output is not None
    c = canon(res.output, NONE)
    crlf = res.output.decode("utf-8").replace("\n", "\r\n").encode("utf-8")
    assert canon(crlf, NONE) == c
    assert canon(b"\xef\xbb\xbf" + res.output, NONE) == c
    assert do_verify(crlf, "p.txt").status is Status.VALID


# --- tamper matrix (§7.4) ---------------------------------------------------------------


@pytest.fixture
def signed(do_sign: SignFn) -> bytes:
    res = do_sign(b"first line\nsecond line\n", "t.txt")
    assert res.output is not None
    return res.output


def test_tamper_body_byte(signed: bytes, do_verify: VerifyFn) -> None:
    i = signed.index(b"second")
    r = do_verify(signed[:i] + b"S" + signed[i + 1 :], "t.txt")
    assert r.status is Status.INVALID and r.reason is Reason.HASH_MISMATCH


def test_tamper_header_notice(signed: bytes, do_verify: VerifyFn) -> None:
    r = do_verify(signed.replace(b"All rights", b"No rights"), "t.txt")
    assert r.reason is Reason.HASH_MISMATCH


def test_tamper_signer_line(signed: bytes, do_verify: VerifyFn) -> None:
    r = do_verify(signed.replace(b"Signer: Test Author", b"Signer: Evil Person"), "t.txt")
    assert r.reason is Reason.HEADER_MISMATCH


def test_tamper_created_line(signed: bytes, do_verify: VerifyFn) -> None:
    r = do_verify(signed.replace(b"Created: 2026-01-02", b"Created: 2020-01-02"), "t.txt")
    assert r.reason is Reason.HEADER_MISMATCH


def test_tamper_statement(signed: bytes, do_verify: VerifyFn) -> None:
    lines = signed.split(b"\n")
    i = lines.index(b"Statement:") + 3
    lines[i] = lines[i][:10] + (b"A" if lines[i][10:11] != b"A" else b"B") + lines[i][11:]
    r = do_verify(b"\n".join(lines), "t.txt")
    assert r.status is Status.INVALID
    assert r.reason in (
        Reason.BAD_SIGNATURE,
        Reason.MALFORMED,
        Reason.HEADER_MISMATCH,
        Reason.HASH_MISMATCH,
    )


def test_tamper_signature_value(signed: bytes, do_verify: VerifyFn) -> None:
    i = signed.index(b"Signature: ") + len(b"Signature: ") + 3
    c = b"A" if signed[i : i + 1] != b"A" else b"B"
    r = do_verify(signed[:i] + c + signed[i + 1 :], "t.txt")
    assert r.status is Status.INVALID and r.reason in (Reason.BAD_SIGNATURE, Reason.MALFORMED)


def test_remove_container(signed: bytes, do_verify: VerifyFn) -> None:
    body = signed.split(b"\n-----BEGIN")[0] + b"\n"
    assert do_verify(body, "t.txt").status is Status.UNSIGNED


def test_duplicate_container(signed: bytes, do_verify: VerifyFn) -> None:
    footer = signed[signed.index(b"-----BEGIN") :]
    r = do_verify(signed + b"\n" + footer, "t.txt")
    assert r.reason is Reason.MULTIPLE_SIGNATURES


def test_truncated_container(signed: bytes, do_verify: VerifyFn) -> None:
    r = do_verify(signed.replace(b"-----END SIGN-ARTIFACTS SIGNATURE-----\n", b""), "t.txt")
    assert r.reason is Reason.MALFORMED


def test_eol_and_bom_conversion_still_valid(signed: bytes, do_verify: VerifyFn) -> None:
    assert do_verify(signed.replace(b"\n", b"\r\n"), "t.txt").status is Status.VALID
    assert do_verify(b"\xef\xbb\xbf" + signed, "t.txt").status is Status.VALID
    assert do_verify(signed + b"\n\n", "t.txt").status is Status.VALID


def test_unknown_key(signed: bytes, do_verify: VerifyFn, other_signer: object) -> None:
    ts = TrustStore([TrustedKey(other_signer.key_id, other_signer.public_raw)])  # type: ignore[attr-defined]
    r = do_verify(signed, "t.txt", trust_store=ts)
    assert r.status is Status.UNKNOWN_KEY and r.embedded_key_consistent is True


def test_signature_from_other_file_rejected(do_sign: SignFn, do_verify: VerifyFn) -> None:
    a = do_sign(b"aaa\n", "a.txt").output
    b = do_sign(b"bbb\n", "b.txt").output
    assert a and b
    spliced = b.split(b"\n-----BEGIN")[0] + b"\n-----BEGIN" + a.split(b"\n-----BEGIN")[1]
    assert do_verify(spliced, "b.txt").reason is Reason.HASH_MISMATCH


# --- option variants (§7.3) --------------------------------------------------------------


def test_automatic_resign(signed: bytes, do_sign: SignFn, do_verify: VerifyFn) -> None:
    res = do_sign(signed, "t.txt")  # FR-15: re-signed automatically, no flag needed
    assert res.output is not None and res.resigned
    assert res.previous is not None and res.previous.status is Status.VALID
    assert any("previous signature: VALID" in w for w in res.warnings)
    out = res.output.decode()
    assert out.count("-----BEGIN SIGN-ARTIFACTS SIGNATURE-----") == 1
    assert out.count("© 2026 Test Author") == 1  # header not re-inserted
    assert do_verify(res.output, "t.txt").status is Status.VALID


def test_detached(do_sign: SignFn, do_verify: VerifyFn) -> None:
    res = do_sign(b"hello\n", "d.txt", detached=True)
    assert res.output is not None and res.sidecar is not None
    assert b"BEGIN SIGN-ARTIFACTS" not in res.output and b"Test Author" in res.output
    assert do_verify(res.output, "d.txt", res.sidecar).status is Status.VALID
    assert do_verify(res.output + b"x", "d.txt", res.sidecar).reason is Reason.HASH_MISMATCH
    again = do_sign(res.output, "d.txt", detached=True)
    assert again.resigned and again.output is not None
    assert again.output.decode().count("© 2026 Test Author") == 1


def test_include_phone(do_sign: SignFn, do_verify: VerifyFn) -> None:
    res = do_sign(b"hello\n", "p.txt")
    assert res.output is not None and b"000-000-0000" not in res.output
    assert b"000-000-0000" not in res.statement.to_bytes()
    stmt_raw, _ = decode_token(
        res.output.decode().split("Statement:")[0]
        and __import__("sign_artifacts.formats.text", fromlist=["x"])
        .TextHandler()
        .extract_signature(res.output, Path("p.txt"))
        .token
    )  # type: ignore[union-attr]
    assert b"000-000-0000" not in stmt_raw
    res = do_sign(b"hello\n", "p.txt", include_phone=True)
    assert (
        res.output is not None and b"Contact: author@example.invalid | 000-000-0000" in res.output
    )
    assert res.statement.signer["phone"] == "000-000-0000"
    assert do_verify(res.output, "p.txt").status is Status.VALID


def test_rejects_non_utf8(do_sign: SignFn) -> None:
    from sign_artifacts.errors import UnsupportedInput

    # A-4 / AD-13: non-UTF-8 or NUL-containing "text" is signed sidecar-only, with a warning.
    for data in (b"\xff\xfe bad", b"nul\x00byte"):
        res = do_sign(data, "x.txt")
        assert res.output is None and res.sidecar is not None and res.auto_sidecar
        assert res.statement.canon == "detached/v1" and res.statement.format == "binary"
        assert any("notice not embedded" in w for w in res.warnings)
    assert UnsupportedInput


def test_input_never_modified(tmp_path: Path, config: object, signer: object) -> None:
    import hashlib

    from sign_artifacts.pipeline import sign_path

    f = tmp_path / "keep.txt"
    f.write_bytes(b"original\n")
    before = hashlib.sha256(f.read_bytes()).hexdigest()
    r = sign_path(f, config=config, signer=signer)  # type: ignore[arg-type]
    assert r.output == tmp_path / "keep.signed.txt"
    assert hashlib.sha256(f.read_bytes()).hexdigest() == before
