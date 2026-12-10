# Makes the shared spgcommon package importable without setting PYTHONPATH (works the same on Windows, macOS and Linux).
import os as _os, sys as _sys

_common = _os.path.abspath(_os.path.join(_os.path.dirname(__file__), "..", "..", "common"))
if _os.path.isdir(_common) and _common not in _sys.path:
    _sys.path.insert(0, _common)
