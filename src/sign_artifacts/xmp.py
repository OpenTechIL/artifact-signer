"""XMP packet builder (ARCHITECTURE §3.7)."""

from __future__ import annotations

from xml.sax.saxutils import escape

from .formats.base import SignContext

SA_NS = "urn:sign-artifacts:xmp:1.0/"
PLUS_NS = "http://ns.useplus.org/ldf/xmp/1.0/"
DMI_PROHIBITED = "http://ns.useplus.org/ldf/vocab/DMI-PROHIBITED"


def web_statement(ctx: SignContext) -> str | None:
    return ctx.notice.license_url or ctx.identity.url


def _e(s: str) -> str:
    return escape(s, {'"': "&quot;"})


def build_xmp_packet(ctx: SignContext) -> bytes:
    i, n = ctx.identity, ctx.notice
    lines = [
        '<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>',
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">',
        ' <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">',
        '  <rdf:Description rdf:about=""',
        '    xmlns:dc="http://purl.org/dc/elements/1.1/"',
        '    xmlns:xmpRights="http://ns.adobe.com/xap/1.0/rights/"',
        '    xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/"',
        '    xmlns:Iptc4xmpCore="http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/"',
        f'    xmlns:plus="{PLUS_NS}"',
        f'    xmlns:sa="{SA_NS}">',
        f"   <dc:creator><rdf:Seq><rdf:li>{_e(i.name)}</rdf:li></rdf:Seq></dc:creator>",
        '   <dc:rights><rdf:Alt><rdf:li xml:lang="x-default">'
        f"{_e(n.notice)}</rdf:li></rdf:Alt></dc:rights>",
        "   <xmpRights:Marked>True</xmpRights:Marked>",
        '   <xmpRights:UsageTerms><rdf:Alt><rdf:li xml:lang="x-default">'
        f"{_e(n.extended)}</rdf:li></rdf:Alt></xmpRights:UsageTerms>",
    ]
    ws = web_statement(ctx)
    if ws:
        lines.append(f"   <xmpRights:WebStatement>{_e(ws)}</xmpRights:WebStatement>")
    if n.tdm_reserved:
        lines.append(f"   <plus:DataMining>{DMI_PROHIBITED}</plus:DataMining>")
    lines += [
        f"   <photoshop:Credit>{_e(i.name)}</photoshop:Credit>",
        '   <Iptc4xmpCore:CreatorContactInfo rdf:parseType="Resource">',
        f"    <Iptc4xmpCore:CiEmailWork>{_e(i.email)}</Iptc4xmpCore:CiEmailWork>",
    ]
    if i.phone:
        lines.append(f"    <Iptc4xmpCore:CiTelWork>{_e(i.phone)}</Iptc4xmpCore:CiTelWork>")
    if i.url:
        lines.append(f"    <Iptc4xmpCore:CiUrlWork>{_e(i.url)}</Iptc4xmpCore:CiUrlWork>")
    lines += [
        "   </Iptc4xmpCore:CreatorContactInfo>",
        f"   <sa:KeyId>{_e(ctx.key_id)}</sa:KeyId>",
        "  </rdf:Description>",
        " </rdf:RDF>",
        "</x:xmpmeta>",
        '<?xpacket end="r"?>',
    ]
    return "\n".join(lines).encode("utf-8")


def summarize_xmp(packet: bytes) -> dict[str, object]:
    """Small best-effort reader for inspect. Oversized packets are not parsed (M-3)."""
    import re

    if len(packet) > 1 << 20:
        return {"error": "XMP packet larger than 1 MiB; not parsed"}

    try:
        text = packet.decode("utf-8", errors="replace")
    except Exception:
        return {}
    out: dict[str, object] = {}
    for label, pat in (
        ("dc:creator", r"<dc:creator>.*?<rdf:li[^>]*>(.*?)</rdf:li>"),
        ("dc:rights", r"<dc:rights>.*?<rdf:li[^>]*>(.*?)</rdf:li>"),
        ("xmpRights:UsageTerms", r"<xmpRights:UsageTerms>.*?<rdf:li[^>]*>(.*?)</rdf:li>"),
        ("xmpRights:WebStatement", r"<xmpRights:WebStatement>(.*?)</xmpRights:WebStatement>"),
        ("contact:email", r"<Iptc4xmpCore:CiEmailWork>(.*?)</Iptc4xmpCore:CiEmailWork>"),
        ("contact:phone", r"<Iptc4xmpCore:CiTelWork>(.*?)</Iptc4xmpCore:CiTelWork>"),
        ("sa:KeyId", r"<sa:KeyId>(.*?)</sa:KeyId>"),
        ("plus:DataMining", r"<plus:DataMining>(.*?)</plus:DataMining>"),
    ):
        m = re.search(pat, text, re.S)
        if m:
            from xml.sax.saxutils import unescape

            out[label] = unescape(m.group(1), {"&quot;": '"'})
    return out
