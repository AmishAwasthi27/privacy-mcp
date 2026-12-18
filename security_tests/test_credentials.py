"""Credential/secret detection regressions (finding #24)."""
import pytest
from privacy_engine.engine import PrivacyEngineSession

SECRETS = {
    "sk-live": "sk-live-abcdef1234567890abcd",
    "sk-proj": "sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12",
    "sk-ant": "sk-ant-api03-Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2",
    "aws": "AKIAIOSFODNN7EXAMPLE",
    "github": "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r",
    "password": "password: Hunter2!x",
}


def _payload(tmp_path, text):
    f = tmp_path / "n.txt"
    f.write_text(text)
    s = PrivacyEngineSession(persist_vault=False)
    try:
        return s.process(str(f), "summarize").ai_payload
    finally:
        s.close()


@pytest.mark.parametrize("name", SECRETS)
def test_secret_never_reaches_payload(tmp_path, name):
    secret = SECRETS[name]
    core = secret.split(": ")[-1]
    assert core not in _payload(tmp_path, f"Staging notes.\nUse {secret} for the box.\n")


def test_pem_private_key_redacted(tmp_path):
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234abcd\n-----END RSA PRIVATE KEY-----"
    assert "MIIEowIBAAKCAQEA1234abcd" not in _payload(tmp_path, f"key follows\n{pem}\n")


def test_credential_column_header_redacted(tmp_path):
    f = tmp_path / "c.csv"
    f.write_text("User,Password,Amount\nu1,Zebra#99Qq,100\nu2,Lion#88Rr,200\n")
    s = PrivacyEngineSession(persist_vault=False)
    try:
        out = s.process(str(f), "total amount").ai_payload
    finally:
        s.close()
    assert "Zebra#99Qq" not in out and "Lion#88Rr" not in out


def test_innocent_prose_not_mangled(tmp_path):
    out = _payload(tmp_path, "A token of appreciation. The password policy requires length.\n")
    assert "token of appreciation" in out and "password policy" in out
