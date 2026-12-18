"""Recall regressions found by the held-out benchmark (eval/recall_benchmark.py), findings #25-#26."""
import subprocess
import sys
from pathlib import Path

import pytest

from privacy_engine.detectors.contextual_detector import detect_address_mentions, detect_contextual, detect_name_introductions
from privacy_engine.detectors.names_gazetteer import GAZETTEER, detect_known_names
from privacy_engine.detectors.structured_detector import detect_structured

REPO = Path(__file__).resolve().parent.parent


def names(t):
    return {e.text for e in detect_name_introductions(t)} | {e.text for e in detect_known_names(t)}


def structured(t, typ):
    return [e.text for e in detect_structured(t) if e.entity_type == typ]


@pytest.mark.parametrize("text,expected", [
    ("Statement of Rohan Fischer\nPAN", "Rohan Fischer"),
    ("Re: onboarding of Aarav Nambiar\n", "Aarav Nambiar"),
    ("User Arjun Nambiar (a@b.com) pasted", "Arjun Nambiar"),
    ("Credited by NEFT from Kavya Petrov to account 123", "Kavya Petrov"),
    ('"name":"Kavya Desai","x":1', "Kavya Desai"),
    ("NAME: MEERA MENON\n", "MEERA MENON"),
    ("FATHER'S NAME: SURESH MENON\n", "SURESH MENON"),
    ("Paid by Rohan Joshi on behalf of Amara Walker today", "Amara Walker"),
    ("Her husband Karthik Reddy accompanied her", "Karthik Reddy"),
    ("Thanks,\nPooja Mehta\n", "Pooja Mehta"),
])
def test_name_cues(text, expected):
    assert expected in names(text)


def test_gazetteer_catches_listed_first_names_without_cue():
    assert "Meera Iyer" in names("Attendees: Meera Iyer, Karthik Reddy, Pooja Mehta")


@pytest.mark.parametrize("benign", [
    "Priya Consulting Services signed", "Amit Logistics Limited signed", "Park Street Hospital reported",
    "Rahul Park Plaza", "Neha Foods Limited",
])
def test_gazetteer_does_not_swallow_company_names(benign):
    assert names(benign) == set()


def test_gazetteer_excludes_ambiguous_common_words():
    for w in ("mark", "grace", "will", "may", "rose", "faith", "hope", "summer", "grant", "june", "april"):
        assert w not in GAZETTEER


def test_unlabeled_street_and_caps_street():
    assert any("Oak Avenue" in e.text for e in detect_address_mentions("lives near 139 Oak Avenue, Chennai today"))
    assert any("MG Road" in e.text for e in detect_address_mentions("near 67 MG Road"))
    for label in ("Residence: 5 Elm Street, Pune", "Home address: 5 Elm Street, Pune", "Ship to 5 Elm Street, Pune"):
        assert detect_address_mentions(label), label


@pytest.mark.parametrize("text,typ,val", [
    ("from 162.138.199.14 at", "IP_ADDRESS", "162.138.199.14"),
    ("Pay via UPI vikram74@oksbi.", "UPI_ID", "vikram74@oksbi"),
    ("Vehicle KA 35 ED 2849 parked", "VEHICLE_PLATE", "KA 35 ED 2849"),
    ("Passport K4517667 issued", "PASSPORT_LIKE", "K4517667"),
    ("call +1 (297) 496-8806 now", "PHONE", "(297) 496-8806"),
])
def test_structured_identifiers(text, typ, val):
    assert any(val in x for x in structured(text, typ))


def test_email_is_not_mistaken_for_upi():
    assert structured("write to a.b@corp.example.org please", "UPI_ID") == []


def test_version_strings_not_ips():
    assert structured("Server version 10.2.3.4 deployed", "IP_ADDRESS") == []


def test_passport_no_with_dot_label():
    assert any(e.text == "K4517667" for e in detect_contextual("Passport No. K4517667. Issued at Delhi."))


@pytest.mark.parametrize("dataset", ["v1", "v2", "v3"])
@pytest.mark.parametrize("names_mode", ["seen", "unseen"])
def test_benchmark_leak_rate_gate(dataset, names_mode):
    """Fails if overall leak rate on the held-out benchmark regresses past 6%."""
    p = subprocess.run(
        [sys.executable, "-m", "eval.recall_benchmark", "--set", dataset, "--names", names_mode, "-n", "40", "--fail-above", "0.06"],
        cwd=str(REPO), capture_output=True, text=True, timeout=600,
    )
    assert p.returncode == 0, p.stdout[-800:]
