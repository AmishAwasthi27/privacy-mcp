"""
Network Guard
==============
Spec ref: v2 spec, section 4 ("NETWORK: BLOCKED"), section 9 (sandbox
"deny-by-default network policy"), section 13 threat table ("unexpected
network connections").

This is a REAL enforcement mechanism, not just documentation — and it was
needed almost immediately: Presidio's built-in email recognizer calls
`tldextract`, which by default tries to fetch a live public-suffix list
from publicsuffix.org on first use. That is exactly the kind of
unexpected outbound call this guard exists to catch and block, discovered
by running the pipeline for real rather than assuming it was network-safe
because "it's just a local library."

Phase 1 note (spec section 9): this Python-level guard is a *defense in
depth* layer, not a replacement for OS-level isolation (WASM/gVisor/
namespaces). It catches accidental/library-level network calls during
development and testing; the sandbox process itself should also be run
with no network route at the OS level in production.
"""

from __future__ import annotations

import socket
from contextlib import contextmanager


class NetworkBlockedError(Exception):
    """Raised when code running inside the privacy engine attempts any
    outbound network connection."""


_real_socket = socket.socket


class _BlockedSocket(socket.socket):
    def connect(self, *_args, **_kwargs):
        raise NetworkBlockedError(
            "Outbound network connection attempted during privacy-engine "
            "processing. This is blocked by design (spec section 4/9/13) — "
            "raw or partially-processed document data must never have a "
            "path to the network."
        )

    def connect_ex(self, *_args, **_kwargs):
        raise NetworkBlockedError(
            "Outbound network connection attempted during privacy-engine processing."
        )


@contextmanager
def no_network():
    """
    Context manager: blocks all outbound socket connections for the
    duration of the `with` block. Wrap any privacy-engine processing call
    in this (see engine.py PrivacyEngineSession.process).
    """
    socket.socket = _BlockedSocket
    try:
        yield
    finally:
        socket.socket = _real_socket
