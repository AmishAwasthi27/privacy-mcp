"""
Pseudonymizer + Encrypted Vault
=================================
Spec ref: v2 spec, section 7 ("Pseudonym Vault Security" — fixes v1's
biggest security gap).

Design:
- Each detected entity is replaced with a stable pseudonym (PERSON_001,
  ACCOUNT_001, ...) consistent within one document/session.
- The real value -> pseudonym mapping ("the vault") is encrypted at rest.
- In production this key comes from the OS keychain (via the `keyring`
  package: macOS Keychain / Windows DPAPI / Linux libsecret). This
  container has no OS keychain daemon, so KeyProvider below falls back to
  a locally-generated key file with a loud comment marking it as the
  fallback path — NOT what should ship to real users.
- Vault is session-scoped by default: caller must explicitly persist it;
  otherwise it lives only in memory / a temp file that the engine wipes
  at session end (see engine.py `close()`).
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.fernet import Fernet

_TOKEN = re.compile(r"\b[A-Z][A-Z_]*_\d{3,}\b")


class KeyProvider:
    """
    Abstraction so swapping in real OS-keychain-backed keys later doesn't
    touch any other module. Spec section 7: "encrypted at rest using a key
    from the OS keychain ... never a hardcoded or file-based key."
    """

    @staticmethod
    def get_or_create_key(key_path: Path) -> bytes:
        try:
            import keyring

            existing = keyring.get_password("privacy-mcp", "vault-key")
            if existing:
                return existing.encode()
            new_key = Fernet.generate_key()
            keyring.set_password("privacy-mcp", "vault-key", new_key.decode())
            return new_key
        except Exception:
            # FALLBACK ONLY — no OS keychain daemon available in this
            # environment. Real deployments must not silently accept this
            # path; the CLI setup step should fail loudly instead (see
            # cli/main.py) if keyring backends are unavailable.
            key_path.parent.mkdir(parents=True, exist_ok=True)
            if key_path.exists():
                return key_path.read_bytes()
            key = Fernet.generate_key()
            key_path.write_bytes(key)
            os.chmod(key_path, 0o600)
            return key


@dataclass
class PseudonymVault:
    """Encrypted, session-scoped mapping of pseudonym -> real value."""

    _fernet: Fernet
    _mapping: dict[str, str] = field(default_factory=dict)  # pseudonym -> real value (plaintext in memory only)
    _counters: dict[str, int] = field(default_factory=dict)  # entity_type -> next index
    _by_value: dict[str, list[str]] = field(default_factory=dict)  # real value -> pseudonyms (reverse index)
    persist_path: Path | None = None

    @classmethod
    def new_session(cls, key: bytes, persist_path: Path | None = None) -> "PseudonymVault":
        vault = cls(_fernet=Fernet(key), persist_path=persist_path)
        if persist_path and persist_path.exists():
            vault._load()
        return vault

    def pseudonym_for(self, entity_type: str, real_value: str) -> str:
        """Return a stable pseudonym for a real value, creating one if new."""
        # Reverse index instead of scanning the whole mapping on every call,
        # which made large tables quadratic. Prefix match is kept: a value seen
        # as EMAIL_ADDRESS is reused when later asked for as EMAIL.
        for pseudo in self._by_value.get(real_value, ()):
            if pseudo.startswith(entity_type):
                return pseudo

        idx = self._counters.get(entity_type, 0) + 1
        self._counters[entity_type] = idx
        pseudonym = f"{entity_type}_{idx:03d}"
        self._mapping[pseudonym] = real_value
        self._by_value.setdefault(real_value, []).append(pseudonym)
        return pseudonym

    def resolve(self, pseudonym: str) -> str | None:
        """Local-only re-identification: pseudonym -> real value.
        Spec section 5: never re-transmitted anywhere, display-only."""
        return self._mapping.get(pseudonym)

    def resolve_text(self, text: str) -> str:
        """Replace every known pseudonym in a block of text with its real
        value — used to personalize the AI's response for on-screen display
        ONLY (spec section 8 worked example, step 10)."""
        # Whole-token match in one pass: plain str.replace turned
        # "PERSON_1000" into "<value of PERSON_100>0" past 999 entities.
        return _TOKEN.sub(lambda m: self._mapping.get(m.group(0), m.group(0)), text)

    def persist(self) -> None:
        """Explicit opt-in persistence only (spec section 7)."""
        if not self.persist_path:
            raise ValueError("No persist_path configured for this vault; persistence must be explicit.")
        blob = json.dumps({"mapping": self._mapping, "counters": self._counters}).encode()
        encrypted = self._fernet.encrypt(blob)
        self.persist_path.parent.mkdir(parents=True, exist_ok=True)
        self.persist_path.write_bytes(encrypted)
        os.chmod(self.persist_path, 0o600)

    def _load(self) -> None:
        encrypted = self.persist_path.read_bytes()
        blob = self._fernet.decrypt(encrypted)
        data = json.loads(blob)
        self._mapping = data["mapping"]
        self._counters = data["counters"]
        self._by_value = {}
        for pseudo, value in self._mapping.items():
            self._by_value.setdefault(value, []).append(pseudo)

    def discard(self) -> None:
        """Session-scoped default: wipe in-memory mapping and delete any
        persisted file. Called at engine session close unless the user
        explicitly opted into persistence (spec section 7)."""
        self._mapping.clear()
        self._counters.clear()
        self._by_value.clear()
        if self.persist_path and self.persist_path.exists():
            self.persist_path.unlink()
