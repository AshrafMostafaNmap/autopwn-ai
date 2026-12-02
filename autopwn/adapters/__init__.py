"""Scanner adapters: every external scanner behind one interface (rule B2).
Importing this package registers them all."""
from . import nse, openvas, passive, ports, web  # noqa: F401  (registration)
from .base import (
                   ADAPTERS,
                   AdapterJob,
                   AdapterResult,
                   ScannerAdapter,
                   failure_text,
                   get,
                   jsonl,
                   register,
                   with_capability,
)

__all__ = ["ADAPTERS", "AdapterJob", "AdapterResult", "ScannerAdapter", "failure_text", "get", "jsonl",
           "register", "with_capability"]
