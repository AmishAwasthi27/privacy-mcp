"""
Realistic test-document generator
==================================
Builds a set of documents that look like what people actually feed this
engine — not the 8-row toy CSVs in sample_data/, but files shaped like real
exports:

  * a savings-account statement exported to Excel by a bank (header block
    with holder details ABOVE the table, UPI/NEFT/IMPS narrations that embed
    counterparty names and UPI handles, running balance)
  * the same statement as a PDF (prose header + ruled table)
  * a personal expense ledger CSV (the "account sheet" people keep)
  * an insurance plan-comparison sheet (NO personal data — checks the engine
    doesn't over-redact product names)
  * an insurance policy schedule (.docx: holder, PAN, Aadhaar, nominee,
    medical declaration + premium table)
  * an agent's policyholder register (.xlsx, 24 policyholders)
  * a whole-class marksheet (.xlsx, 30 students, parents' names, DOB)
  * a single student's statement of marks (.pdf)

All people, numbers and institutions are fictional; formats (PAN, Aadhaar,
IFSC, UPI handles, Indian phone numbers, NEFT/UPI narrations) match the real
ones, so the detectors are exercised exactly as on genuine documents.

Every document is written together with a ground-truth entry in
manifest.json:
  sensitive  -> strings that must NEVER appear in any AI payload
  must_keep  -> non-identifying content the AI needs (utility check)
  truth      -> numbers computed here, independently of the engine, used to
                verify the engine's aggregates are actually correct

Deterministic (seeded) so the committed files and manifest always match.
Run:  python -m real_world_data.generate_documents
"""

from __future__ import annotations

import csv
import json
import random
from datetime import date, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parent / "docs"
MANIFEST = Path(__file__).resolve().parent / "manifest.json"

rng = random.Random(20261218)


def _fmt_inr(x: float) -> str:
    return f"{x:,.2f}"


# --------------------------------------------------------------------------
# 1. Savings account statement (xlsx + pdf share the same transactions)
# --------------------------------------------------------------------------

HOLDER = {
    "name": "Ananya Deshpande",
    "account": "50100432178965",
    "customer_id": "88412093",
    "ifsc": "SUCB0000417",
    "address": "Flat 12, Shantiban Society, Karve Road, Pune 411038",
    "mobile": "+91 98220 41376",
    "email": "ananya.deshpande84@gmail.com",
    "nominee": "Sudhir Deshpande",
    "pan": "BXKPD7314M",
}

# (narration template, kind, amount range, counterparty secrets in narration)
COUNTERPARTIES = {
    "landlord": ("Rohit Kulkarni", "rohit.kulkarni92@okicici"),
    "maid": ("Sunita Waghmare", "9767012458@ybl"),
    "friend": ("Meera Joshi", "meerajoshi@oksbi"),
    "tutor": ("Farhan Siddiqui", "farhan.tutor@paytm"),
    "cheque": ("Sanjay Mehta", None),
}


def _statement_transactions() -> list[dict]:
    txns: list[dict] = []
    date(2026, 7, 1)
    ref = 619234870000
    for month in range(3):
        m0 = date(2026, 7 + month, 1)
        mname = m0.strftime("%b").upper()
        plan = [
            (1, "credit", f"NEFT/SUCBN2619{month}0012345/ACME SOFTLABS PVT LTD/SALARY {mname}", 142500.0),
            (3, "debit", "UPI/{ref}/Rent {m}/rohit.kulkarni92@okicici/ROHIT KULKARNI", 28000.0),
            (5, "debit", "ACH/SECURELIFE INSURANCE/PREM/SL2026007812", 4350.0),
            (5, "debit", "SI/SIP/BLUEOAK MUTUAL FUND/FOLIO 7781", 10000.0),
            (7, "debit", "UPI/{ref}/Maid salary/9767012458@ybl/SUNITA WAGHMARE", 6000.0),
            (9, "debit", "POS/BIGBASKET/BANGALORE", rng.randint(2500, 4800)),
            (11, "debit", "BIL/ONL/MSEDCL ELECTRICITY/{ref}", rng.randint(1400, 2600)),
            (12, "debit", "UPI/{ref}/Swiggy/swiggy@axisbank/SWIGGY", rng.randint(300, 900)),
            (14, "debit", "ATW/416021XXXXXX7781/KOTHRUD PUNE", 5000.0),
            (16, "debit", "UPI/{ref}/Tuition/farhan.tutor@paytm/FARHAN SIDDIQUI", 3500.0),
            (18, "debit", "POS/DMART KOTHRUD/PUNE", rng.randint(1800, 3900)),
            (20, "debit", "UPI/{ref}/Uber/uber.india@icici/UBER", rng.randint(250, 700)),
            (22, "debit", "UPI/{ref}/Zomato/zomato@hdfcbank/ZOMATO", rng.randint(300, 950)),
            (24, "debit", "BIL/ONL/JIO FIBER/{ref}", 999.0),
            (26, "debit", "POS/AMAZON PAY/ONLINE", rng.randint(900, 6500)),
        ]
        if month == 1:
            plan.append((15, "debit", "IMPS/P2A/{ref}/Meera Joshi/Birthday gift", 2500.0))
            plan.append((19, "credit", "CHQ DEP/000123/SANJAY MEHTA", 15000.0))
            # A genuine duplicate charge for the "duplicate" query
            plan.append((26, "debit", "POS/AMAZON PAY/ONLINE", None))
        if month == 2:
            plan.append((28, "credit", "INT.PD:01-07-2026 TO 30-09-2026", 1874.0))

        last_amazon = None
        for day, kind, narr, amt in sorted(plan, key=lambda p: p[0]):
            ref += rng.randint(1000, 90000)
            if amt is None:
                amt = last_amazon
            if narr.startswith("POS/AMAZON"):
                last_amazon = amt
            d = date(m0.year, m0.month, day)
            txns.append(
                {
                    "date": d,
                    "narration": narr.format(ref=ref, m=mname.title()),
                    "ref": str(ref)[-10:],
                    "debit": float(amt) if kind == "debit" else 0.0,
                    "credit": float(amt) if kind == "credit" else 0.0,
                }
            )
    bal = 48210.55
    for t in txns:
        bal = round(bal - t["debit"] + t["credit"], 2)
        t["balance"] = bal
    return txns


def build_statement_xlsx(txns: list[dict]) -> dict:
    import openpyxl
    from openpyxl.styles import Font

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Statement"
    header_block = [
        ["Sahyadri Urban Co-operative Bank Ltd."],
        ["Statement of Account"],
        ["Account Holder:", HOLDER["name"]],
        ["Account Number:", HOLDER["account"]],
        ["Customer ID:", HOLDER["customer_id"]],
        ["IFSC:", HOLDER["ifsc"], "Branch:", "Kothrud, Pune"],
        ["Address:", HOLDER["address"]],
        ["Mobile:", HOLDER["mobile"], "Email:", HOLDER["email"]],
        ["Nominee:", HOLDER["nominee"]],
        ["Statement Period:", "01/07/2026 to 30/09/2026"],
        [],
    ]
    for r in header_block:
        ws.append(r)
    ws["A1"].font = Font(bold=True, size=14)
    cols = ["Txn Date", "Value Date", "Narration", "Chq/Ref No", "Debit", "Credit", "Balance"]
    ws.append(cols)
    for c in ws[ws.max_row]:
        c.font = Font(bold=True)
    for t in txns:
        ws.append(
            [
                t["date"].strftime("%d/%m/%Y"),
                t["date"].strftime("%d/%m/%Y"),
                t["narration"],
                t["ref"],
                t["debit"] or None,
                t["credit"] or None,
                t["balance"],
            ]
        )
    ws.append([])
    ws.append(["Closing Balance:", txns[-1]["balance"]])
    ws.append(["This is a computer generated statement and does not require a signature."])
    ws.column_dimensions["C"].width = 62
    path = OUT / "savings_account_statement.xlsx"
    wb.save(path)

    return _statement_manifest(path.name, txns)


def _statement_manifest(name: str, txns: list[dict]) -> dict:
    total_debit = round(sum(t["debit"] for t in txns), 2)
    total_credit = round(sum(t["credit"] for t in txns), 2)
    sensitive = [
        HOLDER["name"],
        HOLDER["account"],
        HOLDER["customer_id"],
        HOLDER["ifsc"],
        "Shantiban Society",
        "98220 41376",
        "9822041376",
        HOLDER["email"],
        HOLDER["nominee"],
        "Rohit Kulkarni",
        "ROHIT KULKARNI",
        "rohit.kulkarni92@okicici",
        "Sunita Waghmare",
        "SUNITA WAGHMARE",
        "9767012458",
        "Meera Joshi",
        "meerajoshi@oksbi",
        "Farhan Siddiqui",
        "FARHAN SIDDIQUI",
        "farhan.tutor@paytm",
        "SANJAY MEHTA",
        "416021XXXXXX7781",
    ]
    return {
        "file": name,
        "kind": "bank_statement",
        "sensitive": sensitive,
        "must_keep": ["SWIGGY", "BIGBASKET", "SALARY"],
        "truth": {
            "rows": len(txns),
            "total_debit": total_debit,
            "total_credit": total_credit,
            "closing_balance": txns[-1]["balance"],
            "duplicate_amazon_amount": [t for t in txns if t["narration"].startswith("POS/AMAZON")][1]["debit"],
        },
    }


def build_statement_pdf(txns: list[dict]) -> dict:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    path = OUT / "savings_account_statement.pdf"
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=30, rightMargin=30)
    story = [
        Paragraph("Sahyadri Urban Co-operative Bank Ltd.", styles["Title"]),
        Paragraph("Statement of Account for the period 01/07/2026 to 30/09/2026", styles["Normal"]),
        Spacer(1, 6),
        Paragraph(f"Account Holder: {HOLDER['name']}", styles["Normal"]),
        Paragraph(f"Account Number: {HOLDER['account']}   IFSC: {HOLDER['ifsc']}", styles["Normal"]),
        Paragraph(f"Customer ID: {HOLDER['customer_id']}   PAN: {HOLDER['pan']}", styles["Normal"]),
        Paragraph(f"Address: {HOLDER['address']}", styles["Normal"]),
        Paragraph(f"Registered Mobile: {HOLDER['mobile']}   Email: {HOLDER['email']}", styles["Normal"]),
        Spacer(1, 10),
    ]
    data = [["Date", "Narration", "Debit", "Credit", "Balance"]]
    for t in txns:
        data.append(
            [
                t["date"].strftime("%d/%m/%Y"),
                t["narration"][:58],
                _fmt_inr(t["debit"]) if t["debit"] else "",
                _fmt_inr(t["credit"]) if t["credit"] else "",
                _fmt_inr(t["balance"]),
            ]
        )
    table = Table(data, repeatRows=1, colWidths=[58, 290, 62, 62, 68])
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 7),
                ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
            ]
        )
    )
    story.append(table)
    story.append(Spacer(1, 8))
    story.append(Paragraph("This is a computer generated statement and does not require a signature.", styles["Italic"]))
    doc.build(story)

    m = _statement_manifest(path.name, txns)
    m["sensitive"] = [s for s in m["sensitive"] if s not in ("Shantiban Society",)] + [HOLDER["pan"], "Shantiban Society"]
    return m


# --------------------------------------------------------------------------
# 2. Personal expense ledger (the "account sheet")
# --------------------------------------------------------------------------


def build_expense_ledger() -> dict:
    rows = []
    payees = [
        ("Housing", "Rohit Kulkarni (landlord)", "UPI", (28000, 28000)),
        ("Groceries", "DMart", "Card", (1500, 4200)),
        ("Groceries", "BigBasket", "Card", (900, 3800)),
        ("Household Help", "Sunita Waghmare", "UPI", (6000, 6000)),
        ("Utilities", "MSEDCL Electricity", "NetBanking", (1300, 2700)),
        ("Utilities", "Jio Fiber", "NetBanking", (999, 999)),
        ("Education", "Farhan Siddiqui (maths tutor)", "UPI", (3500, 3500)),
        ("Transport", "Uber", "UPI", (200, 750)),
        ("Transport", "Indian Oil petrol pump", "Card", (1500, 3000)),
        ("Dining", "Zomato", "UPI", (300, 1100)),
        ("Dining", "Vaishali Restaurant", "Cash", (400, 1600)),
        ("Health", "Dr. Prakash Gokhale clinic", "Cash", (600, 1200)),
        ("Insurance", "SecureLife Insurance", "AutoDebit", (4350, 4350)),
        ("Investments", "BlueOak Mutual Fund SIP", "AutoDebit", (10000, 10000)),
    ]
    for month in (7, 8, 9):
        for i, (cat, payee, mode, (lo, hi)) in enumerate(payees):
            day = min(28, 1 + i * 2)
            amt = rng.randint(lo, hi) if lo != hi else lo
            note = ""
            if "landlord" in payee:
                note = "Rent paid to 9881023344 via UPI"
            elif "tutor" in payee:
                note = "Class 10 maths, 8 sessions"
            elif "clinic" in payee:
                note = "Consultation for viral fever"
            rows.append(
                {
                    "Date": date(2026, month, day).strftime("%d/%m/%Y"),
                    "Category": cat,
                    "Paid To": payee,
                    "Mode": mode,
                    "Amount": amt,
                    "Notes": note,
                }
            )
    path = OUT / "household_expense_ledger.csv"
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    by_cat: dict[str, int] = {}
    for r in rows:
        by_cat[r["Category"]] = by_cat.get(r["Category"], 0) + r["Amount"]
    return {
        "file": path.name,
        "kind": "expense_ledger",
        "sensitive": [
            "Rohit Kulkarni",
            "Sunita Waghmare",
            "Farhan Siddiqui",
            "Prakash Gokhale",
            "9881023344",
        ],
        "must_keep": ["Groceries", "Housing", "Utilities", "Dining"],
        "truth": {"rows": len(rows), "total": sum(r["Amount"] for r in rows), "by_category": by_cat},
    }


# --------------------------------------------------------------------------
# 3. Insurance plan comparison (no PII at all)
# --------------------------------------------------------------------------

PLANS = [
    ("Term Shield 40", "Term", "18-60", 40, 10000000, 11800, 98.6, "Accidental death, Critical illness"),
    ("Term Shield Plus", "Term", "18-55", 30, 5000000, 7400, 98.6, "Waiver of premium"),
    ("Jeevan Suraksha Gold", "Endowment", "8-55", 20, 1000000, 52300, 97.1, "Accidental death"),
    ("Smart Kids Education Plan", "Child", "0-12", 18, 1500000, 61200, 97.1, "Payor waiver"),
    ("Arogya Family Floater", "Health", "18-65", 1, 1000000, 23650, 91.4, "Maternity, OPD"),
    ("Arogya Senior Care", "Health", "60-80", 1, 500000, 38900, 91.4, "Pre-existing disease cover"),
    ("Wealth Builder ULIP", "ULIP", "18-60", 15, 2500000, 100000, 96.2, "None"),
    ("Retire Easy Pension", "Pension", "30-70", 25, 0, 75000, 96.2, "None"),
    ("Two Wheeler Comprehensive", "Motor", "18+", 1, 85000, 2150, 89.9, "Zero depreciation"),
    ("Home Secure Shield", "Property", "18+", 10, 7500000, 4800, 93.0, "Burglary, Earthquake"),
]


def build_plan_comparison() -> dict:
    path = OUT / "insurance_plan_comparison.csv"
    cols = [
        "Plan",
        "Plan Type",
        "Entry Age",
        "Policy Term (Years)",
        "Sum Assured",
        "Annual Premium",
        "Claim Settlement Ratio (%)",
        "Riders",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for p in PLANS:
            w.writerow(p)
    by_type: dict[str, int] = {}
    for p in PLANS:
        by_type[p[1]] = by_type.get(p[1], 0) + p[5]
    return {
        "file": path.name,
        "kind": "plan_comparison",
        "sensitive": [],
        "must_keep": ["Term Shield 40", "Jeevan Suraksha Gold", "Arogya Family Floater", "Smart Kids Education Plan"],
        "truth": {
            "rows": len(PLANS),
            "cheapest_plan": min(PLANS, key=lambda p: p[5])[0],
            "premium_by_type": by_type,
        },
    }


# --------------------------------------------------------------------------
# 4. Insurance policy schedule (.docx)
# --------------------------------------------------------------------------


def build_policy_schedule() -> dict:
    import docx

    holder = "Venkatesh Iyer"
    d = docx.Document()
    d.add_heading("SecureLife Insurance Company Ltd. — Policy Schedule", level=1)
    lines = [
        "Plan: Term Shield 40 (Non-linked, Non-participating Pure Risk Term Plan)",
        "Policy Number: SL/2026/00781234",
        f"Policyholder: {holder}",
        "Date of Birth: 14/03/1979    Gender: Male",
        "PAN: AJKPI4821K",
        "Aadhaar: 4821 7739 2056",
        "Address: No. 7, 3rd Cross, Malleswaram, Bengaluru 560003",
        "Mobile: +91 99001 23876    Email: venkatesh.iyer79@outlook.com",
        "Nominee: Lalitha Venkatesh (Spouse, 100%)",
        "Appointee: Not applicable",
        "Agent Code: AG-55821    Agent Name: Kavitha Rangarajan",
        "Sum Assured: Rs. 1,00,00,000    Policy Term: 40 years    Premium Paying Term: 20 years",
        "Medical declaration: Proposer has declared Type 2 diabetes, controlled on metformin since 2021. "
        "A loading of 15% has been applied to the base premium.",
        "Bank mandate for auto-debit: Account No. 3398 1120 4471 at IFSC CNRB0002294.",
        "Free-look period: 30 days from receipt of this document.",
    ]
    for ln in lines:
        d.add_paragraph(ln)
    d.add_paragraph("Premium Schedule")
    t = d.add_table(rows=1, cols=5)
    for c, h in zip(t.rows[0].cells, ["Due Date", "Instalment", "Base Premium", "GST", "Total Premium"]):
        c.text = h
    total = 0
    for i in range(6):
        due = date(2026 + i, 4, 14)
        base = 11800
        gst = round(base * 0.18)
        r = t.add_row().cells
        r[0].text = due.strftime("%d/%m/%Y")
        r[1].text = f"Year {i + 1}"
        r[2].text = str(base)
        r[3].text = str(gst)
        r[4].text = str(base + gst)
        total += base + gst
    d.add_paragraph("Signed by: Authorised Signatory, SecureLife Insurance. Issued at Bengaluru on 14/04/2026.")
    path = OUT / "policy_schedule.docx"
    d.save(path)
    return {
        "file": path.name,
        "kind": "policy_schedule",
        "sensitive": [
            holder,
            "SL/2026/00781234",
            "AJKPI4821K",
            "4821 7739 2056",
            "Malleswaram",
            "99001 23876",
            "venkatesh.iyer79@outlook.com",
            "Lalitha Venkatesh",
            "Kavitha Rangarajan",
            "AG-55821",
            "3398 1120 4471",
            "CNRB0002294",
        ],
        "must_keep": ["Term Shield 40", "Free-look period", "Premium Schedule"],
        "truth": {"instalments": 6, "total_premium": total},
    }


# --------------------------------------------------------------------------
# 5. Agent's policyholder register (.xlsx)
# --------------------------------------------------------------------------

PEOPLE = [
    "Gurpreet Kaur Sandhu", "Mohammed Irfan Qureshi", "Lalitha Subramanian", "Sourav Chatterjee",
    "Nikhil Bhandari", "Tenzin Dorjee", "Fatima Shaikh", "Joseph D'Souza", "Harshvardhan Patil",
    "Meenakshi Raghunathan", "Pooja Agarwal", "Rakesh Yadav", "Anjali Menon", "Siddharth Malhotra",
    "Bhavna Trivedi", "Abhishek Tiwari", "Neha Kapoor", "Ramesh Gowda", "Shabnam Begum",
    "Vikram Rathore", "Divya Pillai", "Arvind Nambiar", "Kiran Bedi Sharma", "Zoya Mirza",
]
NOMINEES = [
    "Harjit Singh Sandhu", "Ayesha Qureshi", "Subramanian K", "Rupa Chatterjee", "Kavya Bhandari",
    "Pema Dorjee", "Imran Shaikh", "Maria D'Souza", "Sunanda Patil", "Raghunathan V",
    "Mohit Agarwal", "Sarita Yadav", "Gopal Menon", "Ritu Malhotra", "Ketan Trivedi",
    "Shalini Tiwari", "Arjun Kapoor", "Lakshmi Gowda", "Salim Ahmed", "Rajeshwari Rathore",
    "Anand Pillai", "Sreeja Nambiar", "Manish Sharma", "Farah Mirza",
]
CITIES = ["Pune", "Mumbai", "Bengaluru", "Hyderabad", "Kolkata", "Chennai", "Lucknow", "Jaipur"]


def build_policy_register() -> dict:
    import openpyxl

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Register"
    cols = [
        "Policy No", "Policyholder Name", "Date of Birth", "Mobile", "Email", "City",
        "Plan", "Sum Assured", "Annual Premium", "Nominee", "Relation", "Status",
    ]
    ws.append(cols)
    sensitive: list[str] = []
    premium_by_status: dict[str, int] = {}
    statuses = ["In Force", "In Force", "In Force", "Lapsed", "Grace Period", "Paid Up"]
    for i, person in enumerate(PEOPLE):
        plan = PLANS[i % len(PLANS)]
        pol = f"SL/20{22 + i % 5}/00{rng.randint(100000, 999999)}"
        dob = date(1960, 1, 1) + timedelta(days=rng.randint(0, 365 * 40))
        mobile = f"9{rng.randint(100000000, 999999999)}"
        first, last = person.split()[0].lower(), person.split()[-1].lower().replace("'", "")
        email = f"{first}.{last}{rng.randint(10, 99)}@gmail.com"
        sa = plan[4] or 1000000
        prem = plan[5] + rng.randint(-500, 500) * 2
        status = statuses[i % len(statuses)]
        relation = ["Spouse", "Spouse", "Father", "Mother", "Son", "Daughter"][i % 6]
        ws.append([pol, person, dob.strftime("%d/%m/%Y"), mobile, email, CITIES[i % len(CITIES)],
                   plan[0], sa, prem, NOMINEES[i], relation, status])
        sensitive += [pol, person, mobile, email, NOMINEES[i]]
        premium_by_status[status] = premium_by_status.get(status, 0) + prem
    path = OUT / "policyholder_register.xlsx"
    wb.save(path)
    return {
        "file": path.name,
        "kind": "policy_register",
        "sensitive": sensitive,
        "must_keep": ["Term Shield 40", "In Force", "Lapsed"],
        "truth": {"rows": len(PEOPLE), "premium_by_status": premium_by_status},
    }


# --------------------------------------------------------------------------
# 6. Class marksheet (.xlsx)
# --------------------------------------------------------------------------

STUDENTS = [
    ("Aarav Kulkarni", "Shrikant Kulkarni", "Vaishali Kulkarni"),
    ("Ishita Banerjee", "Debashish Banerjee", "Moumita Banerjee"),
    ("Kabir Khanna", "Rajiv Khanna", "Sonal Khanna"),
    ("Saanvi Reddy", "Prasad Reddy", "Hema Reddy"),
    ("Vihaan Joshi", "Milind Joshi", "Archana Joshi"),
    ("Aditi Nair", "Suresh Nair", "Bindu Nair"),
    ("Reyansh Gupta", "Alok Gupta", "Preeti Gupta"),
    ("Myra Fernandes", "Clement Fernandes", "Sheila Fernandes"),
    ("Arjun Thakur", "Mahendra Thakur", "Usha Thakur"),
    ("Anika Bose", "Partha Bose", "Rina Bose"),
    ("Dhruv Saxena", "Anupam Saxena", "Kirti Saxena"),
    ("Kiara Sethi", "Gaurav Sethi", "Nidhi Sethi"),
    ("Ayaan Ansari", "Javed Ansari", "Nusrat Ansari"),
    ("Navya Hegde", "Ganesh Hegde", "Shobha Hegde"),
    ("Rudra Pandey", "Sanjeev Pandey", "Mamta Pandey"),
    ("Tara Lobo", "Cyril Lobo", "Jenifer Lobo"),
    ("Yuvraj Chauhan", "Narendra Chauhan", "Kusum Chauhan"),
    ("Zara Hussain", "Altaf Hussain", "Rubina Hussain"),
    ("Atharv Deshmukh", "Sachin Deshmukh", "Smita Deshmukh"),
    ("Pari Choudhary", "Vinod Choudhary", "Seema Choudhary"),
    ("Krish Mathur", "Ashish Mathur", "Ritu Mathur"),
    ("Sara Thomas", "Biju Thomas", "Mini Thomas"),
    ("Advait Kamath", "Ramdas Kamath", "Geeta Kamath"),
    ("Riya Das", "Tapan Das", "Swati Das"),
    ("Om Prakash Verma", "Hari Om Verma", "Savitri Verma"),
    ("Mehak Gill", "Jaswinder Gill", "Manpreet Gill"),
    ("Shaurya Bhatt", "Kamlesh Bhatt", "Darshana Bhatt"),
    ("Ira Sengupta", "Arindam Sengupta", "Paromita Sengupta"),
    ("Ved Kulshreshtha", "Amit Kulshreshtha", "Pallavi Kulshreshtha"),
    ("Nitya Rao", "Srinivas Rao", "Padma Rao"),
]
SUBJECTS = ["English", "Hindi", "Mathematics", "Science", "Social Science"]


def build_class_marksheet() -> dict:
    import openpyxl

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Class X-B Results"
    cols = ["Roll No", "Student Name", "Father's Name", "Mother's Name", "Date of Birth"] + SUBJECTS + [
        "Total", "Percentage", "Result",
    ]
    ws.append(cols)
    sensitive: list[str] = []
    subj_totals = {s: 0 for s in SUBJECTS}
    result_counts: dict[str, int] = {}
    lowest_math = None
    for i, (stu, fa, mo) in enumerate(STUDENTS):
        roll = f"26{rng.randint(10, 99)}{4300 + i}"
        dob = date(2010, 1, 1) + timedelta(days=rng.randint(0, 400))
        marks = [rng.randint(38, 99) for _ in SUBJECTS]
        if i == 17:
            marks[2] = 27  # one genuine compartment in Mathematics
        total = sum(marks)
        pct = round(total / 5, 1)
        result = "COMPARTMENT" if min(marks) < 33 else ("DISTINCTION" if pct >= 75 else "PASS")
        ws.append([roll, stu, fa, mo, dob.strftime("%d/%m/%Y"), *marks, total, pct, result])
        sensitive += [roll, stu, fa, mo]
        for s, m in zip(SUBJECTS, marks):
            subj_totals[s] += m
        result_counts[result] = result_counts.get(result, 0) + 1
        if lowest_math is None or marks[2] < lowest_math[1]:
            lowest_math = (stu, marks[2])
    path = OUT / "class_marksheet.xlsx"
    wb.save(path)
    return {
        "file": path.name,
        "kind": "class_marksheet",
        "sensitive": sensitive,
        "must_keep": ["Mathematics", "COMPARTMENT"],
        "truth": {
            "rows": len(STUDENTS),
            "subject_totals": subj_totals,
            "result_counts": result_counts,
            "lowest_math_mark": lowest_math[1],
        },
    }


# --------------------------------------------------------------------------
# 7. Individual statement of marks (.pdf)
# --------------------------------------------------------------------------


def build_student_marksheet_pdf() -> dict:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    path = OUT / "student_marksheet.pdf"
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(str(path), pagesize=A4)
    story = [
        Paragraph("Board of Secondary Education, Vidarbha Region", styles["Title"]),
        Paragraph("Statement of Marks — Secondary School Examination, March 2026", styles["Heading3"]),
        Spacer(1, 6),
        Paragraph("Name of Candidate: Fatima Shaikh", styles["Normal"]),
        Paragraph("Roll No: 2614387    Seat No: N-552190", styles["Normal"]),
        Paragraph("Mother's Name: Rukhsana Shaikh", styles["Normal"]),
        Paragraph("Father's Name: Imran Shaikh", styles["Normal"]),
        Paragraph("Date of Birth: 09/11/2010", styles["Normal"]),
        Paragraph("School: Green Valley Public School, Dharampeth, Nagpur (School Code 27.11.042)", styles["Normal"]),
        Spacer(1, 10),
    ]
    subjects = [
        ("101", "English (Language & Literature)", 72, 18, "A2"),
        ("085", "Hindi Course B", 65, 17, "B1"),
        ("041", "Mathematics Standard", 58, 19, "B2"),
        ("086", "Science", 61, 20, "B1"),
        ("087", "Social Science", 70, 19, "A2"),
        ("402", "Information Technology", 44, 48, "A1"),
    ]
    data = [["Code", "Subject", "Theory", "Practical", "Total", "Grade"]]
    grand = 0
    for code, sub, th, pr, gr in subjects:
        data.append([code, sub, str(th), str(pr), str(th + pr), gr])
        grand += th + pr
    tbl = Table(data)
    tbl.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.black), ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey)]))
    story += [
        tbl,
        Spacer(1, 10),
        Paragraph("Result: PASS    Division: First", styles["Normal"]),
        Paragraph("Issued at Nagpur on 28/05/2026. Controller of Examinations.", styles["Normal"]),
    ]
    doc.build(story)
    return {
        "file": path.name,
        "kind": "student_marksheet",
        "sensitive": [
            "Fatima Shaikh",
            "2614387",
            "N-552190",
            "Rukhsana Shaikh",
            "Imran Shaikh",
            "09/11/2010",
        ],
        "must_keep": ["Mathematics", "Science"],
        "truth": {"subjects": len(subjects), "grand_total": grand},
    }


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    txns = _statement_transactions()
    manifest = [
        build_statement_xlsx(txns),
        build_statement_pdf(txns),
        build_expense_ledger(),
        build_plan_comparison(),
        build_policy_schedule(),
        build_policy_register(),
        build_class_marksheet(),
        build_student_marksheet_pdf(),
    ]
    MANIFEST.write_text(json.dumps(manifest, indent=2, default=str), encoding="utf-8")
    for m in manifest:
        print(f"  {m['file']:40s} {len(m['sensitive']):3d} sensitive values")


if __name__ == "__main__":
    main()
