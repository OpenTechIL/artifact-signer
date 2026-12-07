"""Extension → comment style table (ARCHITECTURE §3.1)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class CommentStyle:
    name: str
    header_mode: Literal["plain", "visible", "wrapped"]
    prefix: str
    open: str
    close: str
    footer_wrapped: bool
    footer_open: str = ""
    footer_close: str = ""

    @property
    def f_open(self) -> str:
        return self.footer_open or (self.open if self.footer_wrapped else "")

    @property
    def f_close(self) -> str:
        return self.footer_close or (self.close if self.footer_wrapped else "")


NONE = CommentStyle("none", "plain", "", "", "", False)
MARKDOWN = CommentStyle("markdown", "visible", "", "<!--", "-->", True)
HASH = CommentStyle("hash", "plain", "# ", "", "", False)
SLASH = CommentStyle("slash", "plain", "// ", "", "", False)
DASHDASH = CommentStyle("dashdash", "plain", "-- ", "", "", False)
CSS = CommentStyle("css", "wrapped", "", "/*", "*/", True)
MARKUP = CommentStyle("markup", "wrapped", "", "<!--", "-->", True)
# XML forbids "--" inside comments, so the footer is a processing instruction (see Deviations).
XML = CommentStyle("xml", "wrapped", "", "<!--", "-->", True, "<?sign-artifacts", "?>")

_TABLE: dict[CommentStyle, tuple[str, ...]] = {
    NONE: (".txt", ".text"),
    MARKDOWN: (".md", ".markdown"),
    HASH: (".py", ".sh", ".bash", ".zsh", ".rb", ".pl", ".r", ".yaml", ".yml", ".toml"),
    SLASH: (
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".java",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".hpp",
        ".cs",
        ".go",
        ".rs",
        ".swift",
        ".kt",
        ".kts",
        ".scala",
    ),
    DASHDASH: (".sql", ".lua", ".hs"),
    CSS: (".css", ".scss", ".less"),
    MARKUP: (".html", ".htm"),
    XML: (".xml", ".svg"),
}

BY_EXT: dict[str, CommentStyle] = {e: s for s, exts in _TABLE.items() for e in exts}
TEXT_EXTENSIONS: frozenset[str] = frozenset(BY_EXT)


def style_for(ext: str) -> CommentStyle | None:
    return BY_EXT.get(ext.lower())
