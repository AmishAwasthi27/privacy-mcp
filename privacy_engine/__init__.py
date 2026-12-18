"""
Privacy Engine package — see engine.py for the orchestrator entry point.

logging_safety is imported first and unconditionally: it locks down every
third-party logger known to be able to emit raw document content at DEBUG
level (a real finding — see logging_safety.py docstring), before any
detector module has a chance to run.
"""
from . import logging_safety  # noqa: F401  (import side-effect: locks down loggers)
from .engine import PrivacyEngineSession, ConsentPreview

__all__ = ["PrivacyEngineSession", "ConsentPreview"]
