"""Config directory resolution (ARCHITECTURE §2.1)."""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
from pathlib import Path

ENV_HOME = "SIGN_ARTIFACTS_HOME"
APP = "sign-artifacts"


def config_dir(create: bool = False) -> Path:
    """Return the configuration directory.

    Order: $SIGN_ARTIFACTS_HOME, %APPDATA% (Windows), $XDG_CONFIG_HOME, ~/.config.
    """
    env = os.environ.get(ENV_HOME)
    if env:
        root = Path(env).expanduser()
    elif sys.platform == "win32" and os.environ.get("APPDATA"):
        root = Path(os.environ["APPDATA"]) / APP
    elif os.environ.get("XDG_CONFIG_HOME"):
        root = Path(os.environ["XDG_CONFIG_HOME"]).expanduser() / APP
    else:
        root = Path.home() / ".config" / APP
    if create:
        ensure_private_dir(root)
    return root


def ensure_private_dir(path: Path) -> None:
    """Create ``path`` (mode 0700). An existing directory is left as is (review I-4)."""
    if path.is_dir():
        return
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        path.chmod(0o700)


def write_private(path: Path, text: str) -> None:
    """Atomically write a 0600 file via a unique temp name (review I-5, L-5)."""
    ensure_private_dir(path.parent)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        if os.name == "posix":
            os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def check_not_writable_by_others(path: Path, what: str) -> None:
    """Refuse files (and their directory) that others could have changed (review L-5)."""
    if os.name != "posix":
        return
    from .errors import KeyPermissionError

    for p in (path, path.parent):
        try:
            st = p.stat()
        except OSError:
            continue
        if st.st_mode & 0o022:
            raise KeyPermissionError(
                f"{what} {p} is writable by group/others ({oct(st.st_mode & 0o777)}); "
                f"refusing to use it. Run: chmod go-w '{p}'"
            )
        if st.st_uid != os.getuid() and st.st_uid != 0:
            raise KeyPermissionError(f"{what} {p} is not owned by the current user")


def config_file() -> Path:
    return config_dir() / "config.toml"


def trusted_keys_file() -> Path:
    return config_dir() / "trusted_keys.json"


def keys_dir() -> Path:
    return config_dir() / "keys"
