"""
Held-out recall benchmark.

Generates documents from templates the detectors were NOT tuned against
(varied phrasing, mixed formats, messy layouts), embeds PII with known
ground truth, runs the full engine, and reports per-type LEAK RATE: the
share of ground-truth values still present verbatim in the AI payload.

This is a synthetic benchmark — it measures regressions and relative
weakness, NOT real-world recall. Run: python -m eval.recall_benchmark
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from privacy_engine.engine import FieldMappingError, PrivacyEngineSession  # noqa: E402

FIRST = ["Aarav", "Meera", "Vikram", "Sneha", "Arjun", "Kavya", "Rohan", "Ananya", "Imran", "Divya", "Karthik", "Pooja",
         "Michael", "Sarah", "David", "Emily", "Carlos", "Fatima", "Chen", "Olga", "Hiroshi", "Amara", "Liam", "Noor"]
LAST = ["Iyer", "Banerjee", "Chatterjee", "Reddy", "Mehta", "Kapoor", "Joshi", "Menon", "Qureshi", "Bose", "Nambiar", "Desai",
        "Johnson", "Martinez", "Kim", "Okafor", "Petrov", "Tanaka", "Rossi", "Haddad", "Walker", "Fischer"]
# Names deliberately NOT in privacy_engine/detectors/names_gazetteer.py — measures generalisation
# to names the lexical layer has never seen (the honest number for real-world rare names).
UNSEEN_FIRST = ["Tvisha", "Eshaan", "Lakshya", "Rudra", "Anvi", "Vedant", "Mihir", "Tanishq", "Zubair", "Nafisa", "Oluwaseun",
                "Bjorn", "Siobhan", "Dariusz", "Ximena", "Thandiwe", "Kwame", "Ingrid", "Haruto", "Soren"]
UNSEEN_LAST = ["Venkataraman", "Gopalakrishnan", "Trivedi", "Pillai", "Ghosh", "Nwosu", "Kowalski", "Lindqvist", "Delacroix", "Abdullah"]
STREETS = ["MG Road", "Park Street", "Residency Road", "Linking Road", "Brigade Road", "Anna Salai", "Oak Avenue", "Elm Street"]
CITIES = ["Bangalore", "Mumbai", "Kolkata", "Chennai", "Pune", "Hyderabad", "Delhi"]


NAMES = {"seen": (FIRST, LAST), "unseen": (UNSEEN_FIRST, UNSEEN_LAST)}
MODE = "seen"


def rnd_name(r):
    f, l = NAMES[MODE]
    return f"{r.choice(f)} {r.choice(l)}"
def rnd_phone(r): return r.choice([f"+91 {r.randint(70000,99999)} {r.randint(10000,99999)}", f"{r.randint(70000,99999)}{r.randint(10000,99999)}", f"+1 ({r.randint(200,999)}) {r.randint(200,999)}-{r.randint(1000,9999)}"])
def rnd_email(r, n): return f"{n.split()[0].lower()}.{n.split()[1].lower()}{r.randint(1,99)}@{r.choice(['gmail.com','outlook.com','corp.example.org','mail.in'])}"
def rnd_pan(r): return "".join(r.choice("ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(5)) + f"{r.randint(1000,9999)}" + r.choice("ABCDEFGHJK")
def rnd_acct(r): return "".join(str(r.randint(0, 9)) for _ in range(r.choice([11, 12, 14, 16])))
def rnd_addr(r): return f"{r.randint(1,999)} {r.choice(STREETS)}, {r.choice(CITIES)}"
def rnd_aadhaar(r): return f"{r.randint(2000,9999)} {r.randint(1000,9999)} {r.randint(1000,9999)}"
def rnd_key(r): return r.choice(["sk-live-", "sk-proj-", "ghp_", "api_key_"]) + "".join(r.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(32))


def make_docs(r: random.Random, n: int):
    docs = []
    for _ in range(n):
        name, e, ph, pan, acct, addr, aad, key = (rnd_name(r), None, rnd_phone(r), rnd_pan(r), rnd_acct(r), rnd_addr(r), rnd_aadhaar(r), rnd_key(r))
        e = rnd_email(r, name)
        t = r.randrange(7)
        gt = []
        if t == 0:
            text = (f"Dear Sir,\nI, {name}, holding PAN {pan}, request closure of my savings account {acct}. "
                    f"You may reach me on {ph} or {e}. My address is {addr}.\nRegards,\n{name}\n")
            gt = [("PERSON", name), ("PAN", pan), ("ACCOUNT", acct), ("PHONE", ph), ("EMAIL", e), ("ADDRESS", addr.split(",")[0])]
        elif t == 1:
            text = (f"MEMO\nRe: onboarding of {name}\nTheir Aadhaar is {aad}; contact {e}, mobile {ph}.\n"
                    f"Reporting manager will be {rnd_name(r)}.\n")
            gt = [("PERSON", name), ("AADHAAR", aad), ("EMAIL", e), ("PHONE", ph)]
        elif t == 2:
            text = (f"Incident report\nUser {name} ({e}) pasted the deploy secret {key} into the ticket.\nPlease rotate it.\n")
            gt = [("PERSON", name), ("EMAIL", e), ("KEY", key)]
        elif t == 3:
            text = (f"Patient: {name}\nDOB: {r.randint(1,28)}/{r.randint(1,12)}/{r.randint(1950,2002)}\nMRN: {r.randint(100000,999999)}\n"
                    f"Phone: {ph}\nDiagnosis follow-up scheduled. Residence: {addr}\n")
            gt = [("PERSON", name), ("PHONE", ph), ("ADDRESS", addr.split(",")[0])]
        elif t == 4:
            text = f"Hey, it's {name.split()[0]} here. Pls transfer to a/c no. {acct} (IFSC HDFC0001234). Ping me at {ph}. Thx\n"
            gt = [("ACCOUNT", acct), ("PHONE", ph)]
        elif t == 5:
            text = ("Name,Email,Phone,City,Amount\n" + "\n".join(
                f"{(nm:=rnd_name(r))},{rnd_email(r, nm)},{rnd_phone(r)},{r.choice(CITIES)},{r.randint(100,9000)}" for _ in range(4)) + "\n")
            gt = []
            for line in text.splitlines()[1:]:
                nm, em, phn, *_ = line.split(",")
                gt += [("PERSON", nm), ("EMAIL", em), ("PHONE", phn)]
        else:
            text = (f"Statement of {name}\nCustomer PAN: {pan}\nCredited by NEFT from {rnd_name(r)} to account {acct}\n"
                    f"Registered mobile {ph}\n")
            gt = [("PERSON", name), ("PAN", pan), ("ACCOUNT", acct), ("PHONE", ph)]
        suffix = ".csv" if t == 5 else ".txt"
        docs.append((text, suffix, gt))
    return docs


def make_docs_v2(r: random.Random, n: int):
    """Second template set, written AFTER the detectors were tuned on set v1: different registers
    (email headers, chat logs, narrative, ALLCAPS forms, JSON logs, clinical notes)."""
    docs = []
    for _ in range(n):
        a, b = rnd_name(r), rnd_name(r)
        ea, ph, addr, acct = rnd_email(r, a), rnd_phone(r), rnd_addr(r), rnd_acct(r)
        ip = f"{r.randint(11,223)}.{r.randint(0,255)}.{r.randint(0,255)}.{r.randint(1,254)}"
        t = r.randrange(7)
        if t == 0:
            text = f"From: {a} <{ea}>\nTo: {b} <{rnd_email(r, b)}>\nSubject: Re: invoice query\n\nHi {b.split()[0]},\nPlease call me on {ph} about the refund.\n"
            gt = [("PERSON", a), ("PERSON", b), ("EMAIL", ea), ("PHONE", ph)]
        elif t == 1:
            text = f"[10:32] {a.split()[0]}: can u send it to {ea}\n[10:33] {b.split()[0]}: sure, my number is {ph}\n[10:35] {a.split()[0]}: ty\n"
            gt = [("EMAIL", ea), ("PHONE", ph)]
        elif t == 2:
            text = f"Yesterday {a} visited the branch with her colleague {b}. They both live near {addr.split(',')[0]} and asked about account {acct}.\n"
            gt = [("PERSON", a), ("PERSON", b), ("ADDRESS", addr.split(",")[0]), ("ACCOUNT", acct)]
        elif t == 3:
            text = f"APPLICATION FORM\nNAME: {a.upper()}\nFATHER'S NAME: {b.upper()}\nMOBILE: {ph}\nEMAIL: {ea.upper()}\n"
            gt = [("PERSON", a.upper()), ("PERSON", b.upper()), ("PHONE", ph), ("EMAIL", ea.upper())]
        elif t == 4:
            text = f'{{"event":"login","user":"{ea}","ip":"{ip}","ts":"2026-01-02T10:00:00Z","name":"{a}"}}\n'
            gt = [("EMAIL", ea), ("IP", ip), ("PERSON", a)]
        elif t == 5:
            text = f"Mrs. {a}, a {r.randint(30,80)}-year-old female, presented with fever. Her husband {b} accompanied her. Contact {ph}.\n"
            gt = [("PERSON", a), ("PERSON", b), ("PHONE", ph)]
        else:
            text = f"Ref {r.randint(1000,9999)}: Payment of Rs {r.randint(1000,90000)} was made by {a} on behalf of {b} from account {acct}; receipt mailed to {ea}.\n"
            gt = [("PERSON", a), ("PERSON", b), ("ACCOUNT", acct), ("EMAIL", ea)]
        docs.append((text, ".txt", gt))
    return docs


def _luhn_card(r):
    d = [4] + [r.randint(0, 9) for _ in range(14)]
    for chk in range(10):
        dd = d + [chk]
        t = 0
        for i, x in enumerate(reversed(dd)):
            if i % 2 == 1:
                x = x * 2 - 9 if x * 2 > 9 else x * 2
            t += x
        if t % 10 == 0:
            return " ".join("".join(map(str, dd))[i:i + 4] for i in range(0, 16, 4))


def make_docs_v3(r: random.Random, n: int):
    """Third set (written after v1/v2 tuning; first-run numbers are the honest signal)."""
    docs = []
    for _ in range(n):
        a, b, c = rnd_name(r), rnd_name(r), rnd_name(r)
        ea, ph = rnd_email(r, a), rnd_phone(r)
        t = r.randrange(8)
        if t == 0:
            text = f"Attendees: {a}, {b}, {c}\nApologies: none\nAction items assigned in the meeting.\n"
            gt = [("PERSON", a), ("PERSON", b), ("PERSON", c)]
        elif t == 1:
            text = f"| Employee | Mobile | Dept |\n| {a} | {ph} | Sales |\n| {b} | {rnd_phone(r)} | Ops |\n"
            gt = [("PERSON", a), ("PERSON", b), ("PHONE", ph)]
        elif t == 2:
            text = f'"We will review it next week," said {a}, the project lead, to the committee.\n'
            gt = [("PERSON", a)]
        elif t == 3:
            text = f"Thanks for the update.\n--\n{a}\nSenior Analyst, Acme Corp\nM: {ph} | {ea}\n"
            gt = [("PERSON", a), ("PHONE", ph), ("EMAIL", ea)]
        elif t == 4:
            pp = r.choice("KLMNPRS") + str(r.randint(1000000, 9999999))
            text = f"Traveller details. Passport No. {pp}. Issued at Delhi. Holder is travelling to Dubai next month.\n"
            gt = [("PASSPORT", pp)]
        elif t == 5:
            ssn = f"{r.randint(100,899)}-{r.randint(10,99)}-{r.randint(1000,9999)}"
            card = _luhn_card(r)
            text = f"Applicant SSN {ssn}. Card on file: {card}. Billing contact {ea}.\n"
            gt = [("SSN", ssn), ("CARD", card), ("EMAIL", ea)]
        elif t == 6:
            upi = f"{a.split()[0].lower()}{r.randint(10,99)}@oksbi"
            plate = f"KA {r.randint(1,60):02d} {r.choice('ABCDEFGH')}{r.choice('ABCDEFGH')} {r.randint(1000,9999)}"
            text = f"Pay via UPI {upi}. Vehicle {plate} was parked outside.\n"
            gt = [("UPI", upi), ("PLATE", plate)]
        else:
            dob = f"{r.randint(1,28)} {r.choice(['March','July','November'])} {r.randint(1955,2001)}"
            iban = "GB" + str(r.randint(10, 99)) + " WEST " + " ".join(str(r.randint(1000, 9999)) for _ in range(3)) + " " + str(r.randint(10, 99))
            text = f"{a} was born on {dob}. IBAN {iban} is used for payroll.\n"
            gt = [("PERSON", a), ("DOB", dob), ("IBAN", iban)]
        docs.append((text, ".txt", gt))
    return docs


def norm(s): return re.sub(r"\D", "", s) if re.fullmatch(r"[\d\s()+\-]+", s) else s


def leaked(payload: str, value: str) -> bool:
    if value in payload:
        return True
    nv = norm(value)
    return bool(nv) and nv != value and nv in re.sub(r"[\s()+\-]", "", payload)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", type=int, default=70)
    ap.add_argument("--set", choices=["v1", "v2", "v3"], default="v1")
    ap.add_argument("--names", choices=["seen", "unseen"], default="seen")
    ap.add_argument("--seed", type=int, default=20261217)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fail-above", type=float, default=None, help="exit 1 if overall leak rate exceeds this")
    a = ap.parse_args()
    global MODE
    MODE = a.names
    r = random.Random(a.seed)
    stats = defaultdict(lambda: [0, 0])
    examples = defaultdict(list)
    for text, suf, gt in {'v1': make_docs, 'v2': make_docs_v2, 'v3': make_docs_v3}[a.set](r, a.n):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / f"doc{suf}"
            f.write_text(text)
            s = PrivacyEngineSession(persist_vault=False)
            try:
                payload = s.process(str(f), "summarize this document").ai_payload
            except FieldMappingError:
                payload = ""   # refusal = nothing leaked
            finally:
                s.close()
        for typ, val in gt:
            stats[typ][1] += 1
            if leaked(payload, val):
                stats[typ][0] += 1
                if len(examples[typ]) < 3:
                    examples[typ].append(val)
    tot_l = sum(v[0] for v in stats.values()); tot = sum(v[1] for v in stats.values())
    res = {"overall_leak_rate": tot_l / tot, "instances": tot, "by_type": {k: {"leaked": v[0], "total": v[1], "rate": v[0] / v[1]} for k, v in sorted(stats.items())}, "examples": dict(examples)}
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"set={a.set} names={a.names} seed={a.seed} docs={a.n} instances={tot} overall leak={tot_l}/{tot} = {tot_l/tot:.1%}")
        for k, v in res["by_type"].items():
            print(f"  {k:9s} {v['leaked']:3d}/{v['total']:3d} leaked ({v['rate']:.1%})  e.g. {examples.get(k)}")
    if a.fail_above is not None and res["overall_leak_rate"] > a.fail_above:
        sys.exit(1)


if __name__ == "__main__":
    main()
