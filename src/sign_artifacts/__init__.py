"""sign-artifacts: mark and sign your own artifacts with a copyright notice.

A VALID signature proves the file is unmodified since it was signed with a given key.
It does not prove authorship or creation date.
"""

__version__ = "0.1.0"

from .api import (
    InspectReport,
    Reason,
    SignOptions,
    SignResult,
    Status,
    VerifyResult,
    inspect_file,
    load_signer,
    sign_bytes,
    sign_file,
    verify_bytes,
    verify_file,
)

__all__ = [
    "InspectReport",
    "Reason",
    "SignOptions",
    "SignResult",
    "Status",
    "VerifyResult",
    "__version__",
    "inspect_file",
    "load_signer",
    "sign_bytes",
    "sign_file",
    "verify_bytes",
    "verify_file",
]
