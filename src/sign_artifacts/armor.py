"""Render/parse the text armor block (text footer + .sig sidecar) (ARCHITECTURE §3.1)."""

from __future__ import annotations

from dataclasses import dataclass

from .errors import MalformedSignature
from .statement import b64url_decode, b64url_encode, encode_token
from .textsafe import first_unsafe

BEGIN = "-----BEGIN SIGN-ARTIFACTS SIGNATURE-----"
END = "-----END SIGN-ARTIFACTS SIGNATURE-----"
CHUNK = 64
FIELDS = ("Version", "Signer", "Key-Id", "Created")


@dataclass(frozen=True)
class ArmorFields:
    version: str
    signer: str
    key_id: str
    created: str


def render_lines(*, statement: bytes, sig: bytes, fields: ArmorFields) -> list[str]:
    """Armor lines without prefix/wrapper/EOL."""
    s = b64url_encode(statement)
    lines = [
        BEGIN,
        f"Version: {fields.version}",
        f"Signer: {fields.signer}",
        f"Key-Id: {fields.key_id}",
        f"Created: {fields.created}",
        "Statement:",
    ]
    lines += [" " + s[i : i + CHUNK] for i in range(0, len(s), CHUNK)]
    lines += [f"Signature: {b64url_encode(sig)}", END]
    return lines


def parse_lines(lines: list[str]) -> tuple[str, dict[str, str]]:
    """Parse armor lines (prefix already removed, BEGIN..END inclusive) → (token, fields).

    The grammar is closed (security review C-1): the block must be byte-identical to
    ``render_lines()`` of its own statement, signature and fields. Unknown lines, odd chunking,
    reordering and unsafe characters are all rejected, so nothing in the unsigned block can
    carry extra content.
    """
    for line in lines:
        bad = first_unsafe(line)
        if bad is not None:
            raise MalformedSignature(
                f"control/line-separator character U+{ord(bad):04X} in signature block"
            )
    if len(lines) < 9 or lines[0] != BEGIN or lines[-1] != END:
        raise MalformedSignature("armor must start with BEGIN and end with END")
    fields: dict[str, str] = {}
    for idx, name in enumerate(FIELDS, start=1):
        key, sep, val = lines[idx].partition(": ")
        if key != name or not sep:
            raise MalformedSignature(f"armor line {idx + 1} must be {name}:")
        fields[name] = val
    if lines[5] != "Statement:":
        raise MalformedSignature("armor line 6 must be Statement:")
    chunks = []
    k = 6
    while k < len(lines) and lines[k].startswith(" "):
        chunks.append(lines[k][1:])
        k += 1
    if k != len(lines) - 2 or not lines[k].startswith("Signature: "):
        raise MalformedSignature("armor must end with Signature: and END")
    statement = b64url_decode("".join(chunks))
    signature = b64url_decode(lines[k][len("Signature: ") :])
    if not statement:
        raise MalformedSignature("empty statement")
    expected = render_lines(
        statement=statement,
        sig=signature,
        fields=ArmorFields(
            fields["Version"], fields["Signer"], fields["Key-Id"], fields["Created"]
        ),
    )
    if expected != lines:
        raise MalformedSignature("signature block is not in canonical form")
    for name in ("Version", "Key-Id", "Created"):
        if not fields[name].isascii():
            raise MalformedSignature(f"armor {name} must be ASCII")
    return encode_token(statement, signature), fields


def render_sidecar(*, statement: bytes, sig: bytes, fields: ArmorFields) -> bytes:
    return ("\n".join(render_lines(statement=statement, sig=sig, fields=fields)) + "\n").encode()


def parse_sidecar(data: bytes) -> tuple[str, dict[str, str]]:
    if len(data) > 64 * 1024:
        raise MalformedSignature("sidecar too large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise MalformedSignature("sidecar is not UTF-8") from None
    lines = text.replace("\r\n", "\n").split("\n")
    while lines and lines[-1] == "":
        lines.pop()
    if sum(1 for x in lines if x == BEGIN) > 1:
        from .errors import MultipleSignatures

        raise MultipleSignatures("sidecar holds more than one signature block")
    return parse_lines(lines)
