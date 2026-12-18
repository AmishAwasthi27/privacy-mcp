# Real-world test documents

Documents shaped like what people actually feed this engine, instead of the
8-row toy files in `sample_data/`. Every person, number and institution is
fictional, but the **formats are real**: PAN, Aadhaar, IFSC, UPI handles,
Indian mobile numbers, masked card numbers, and NEFT/UPI/IMPS/cheque
narrations. That way the detectors are exercised the same way as on genuine
documents.

| File | Shaped like | What makes it hard |
|---|---|---|
| `savings_account_statement.xlsx` | Bank's Excel export | Holder details in a header block *above* the table; UPI narrations embed payee names, UPI IDs, masked card; footer rows |
| `savings_account_statement.pdf` | Bank's PDF statement | Prose header + ruled table, PAN in header |
| `household_expense_ledger.csv` | Personal "account sheet" | Landlord/maid/tutor names in a "Paid To" column, phone in notes |
| `insurance_plan_comparison.csv` | Plan brochure | **No** personal data; plan names like "Jeevan Suraksha Gold" look like people to NER |
| `policy_schedule.docx` | Insurer's policy schedule | PAN, Aadhaar, nominee, agent code, medical declaration, bank mandate + premium table |
| `policyholder_register.xlsx` | Agent's register (24 rows) | Nominee column has no "name" in its header |
| `class_marksheet.xlsx` | Class result sheet (30 rows) | Student + father + mother names, roll numbers, DOB |
| `student_marksheet.pdf` | Board statement of marks | Seat/roll numbers, parents' names, numeric subject codes |

`manifest.json` holds the ground truth for each file:

- `sensitive`: values that must never appear in an AI payload
- `must_keep`: content the AI needs
- `truth`: totals computed independently of the engine

Regenerate (deterministic, seeded):

```bash
python -m real_world_data.generate_documents
```

Tests: `security_tests/test_real_world_documents.py`. These cover privacy for
every file × 3 query phrasings, accuracy against `truth`, utility, the MCP
protocol end to end, and regressions for the engine bugs this dataset found.
