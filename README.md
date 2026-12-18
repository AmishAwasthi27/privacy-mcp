# Privacy-MCP — Phase 1 Scaffold

A local, sandboxed privacy engine that lets an AI reason about sensitive
documents (bank statements, receipts, invoices) without raw personal data
ever leaving the device — and without the user having to just trust that.

Full design spec: [`privacy_preserving_mcp_spec_v2.md`](./privacy_preserving_mcp_spec_v2.md)
As-built architecture + real findings from building this: [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)
Production isolation strategy: [`sandbox/README.md`](./sandbox/README.md)

## What this does

```
Raw document (CSV/Excel/Word/text/PDF/image)
        │
        ▼
Local privacy engine (parse → sanitize → detect → minimize)
        │
        ▼
Consent screen — you see exactly what's about to be sent
        │
        ▼  (only after you approve)
MCP tool → your AI client
```

- **Two-tier minimization**: simple questions ("summarize my spending")
  get answered from locally-computed aggregates — raw transaction rows
  never reach the AI at all. Questions that need row-level reasoning
  ("does anything look like a duplicate charge") get pseudonymized,
  generalized rows instead of raw ones.
- **Consent before send**: every payload is shown to you, with an explicit
  list of what was excluded, before anything reaches the AI.
- **Fails loudly, not silently**: if the engine can't confidently identify
  which columns are sensitive, it refuses to process rather than guessing
  wrong (see `docs/ARCHITECTURE.md` for why this rule exists).

## Install as `/privacy-mcp` in your AI tools

One line installs the tool and registers `/privacy-mcp` with every supported AI tool it finds:

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/AmishAwasthi27/privacy-mcp/main/install.sh | sh
```
```powershell
# Windows
irm https://raw.githubusercontent.com/AmishAwasthi27/privacy-mcp/main/install.ps1 | iex
```

Or do it in two steps: `pipx install git+https://github.com/AmishAwasthi27/privacy-mcp`, then `privacy-mcp install`
(add `--dry-run` to preview, `--client <name>` to pick tools, `--root DIR` to limit folders, `--uninstall` to remove).

Then, in any of them:

```
/privacy-mcp ~/Documents/statement.xlsx how much did I spend on rent this quarter?
```

| AI tool | `/privacy-mcp` command | MCP tool `private_summary` |
|---|---|---|
| Claude Code | skill (`SKILL.md`) | yes |
| Claude Desktop | via the MCP prompt menu | yes |
| OpenAI Codex | skill + `/prompts:privacy-mcp` | yes |
| Gemini CLI | custom command (`.toml`) | yes |
| Cursor | custom command | yes |
| VS Code (GitHub Copilot) | prompt file | yes |
| Windsurf | via the MCP prompt | yes |
| Any other MCP client | the server's `privacy-mcp` prompt | yes |
| Any agent that can run commands | `skills/privacy-mcp/SKILL.md` instructions | `privacy-mcp process … --dialog` |

How it stays portable: everything is built on two open standards, the **Model Context Protocol** and
**Agent Skills** (`SKILL.md`). Each tool's own command format is generated from one template in
`cli/install.py`, so supporting a new tool is one entry in its `CLIENTS` table.

Consent works everywhere: if the AI tool can ask you itself (MCP elicitation), it does. Otherwise a
local window opens showing exactly what would be shared, and nothing is sent unless you click
**Send to AI**. With no display at all, the request is refused.

## Quick start (from a checkout)

```bash
pip install -r requirements.txt
pip install https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl

python -m cli.main setup
python -m cli.main process sample_data/bank_statement.csv "Summarize my yearly spending"
```

Try a row-level query:
```bash
python -m cli.main process sample_data/bank_statement.csv "Does anything look like a duplicate charge?"
```

Run as an MCP server for an AI client to connect to:
```bash
python -m cli.main serve
```

Try the other domains:
```bash
python -m cli.main process sample_data/ca_ledger.csv "Summarize my income and expenses for the quarter"
python -m cli.main process sample_data/academic_transcript.txt "Summarize my academic performance"
python -m cli.main process sample_data/medical_report.txt "Summarize my diagnosis and next steps"
python -m cli.main process sample_data/legal_contract.txt "Summarize the key terms and obligations"
python -m cli.main process sample_data/hr_payroll.csv "Summarize total compensation by department"
python -m cli.main process sample_data/insurance_claim.txt "Summarize the claim status and next steps"
python -m cli.main process sample_data/support_ticket.txt "Summarize this ticket and suggest a resolution"
python -m cli.main process sample_data/resume.txt "Summarize this candidate's experience"
python -m cli.main process sample_data/survey_data.csv "Which respondents gave the lowest ratings and why?"
python -m cli.main process sample_data/real_estate.txt "Summarize this sale agreement"
python -m cli.main process sample_data/travel_booking.txt "Summarize this booking"
python -m cli.main process sample_data/govt_form.txt "Summarize this application"
python -m cli.main process sample_data/bank_statement.xlsx "Summarize my spending"
python -m cli.main process sample_data/service_agreement.docx "Summarize this contract and the payment schedule"
```

Run in an isolated Linux sandbox — no network, own namespaces, and a filesystem jail where the worker sees only its input file (Linux only, needs util-linux + CAP_SYS_ADMIN — see `sandbox/README.md`):
```bash
python -m cli.main process sample_data/bank_statement.csv "Summarize my spending" --sandboxed
```

Persist the pseudonym vault across sessions (Phase 2):
```bash
python -m cli.main process sample_data/bank_statement.csv "Summarize my spending" --persist
```

Run the security test suite:
```bash
python -m pytest security_tests/ -v
```

Run the realistic-document suite (bank statement, policy schedule, marksheets, … with ground truth — see `real_world_data/README.md`):
```bash
python -m pytest security_tests/test_real_world_documents.py -v
```

Generate the dependency manifest (Phase 3 first step — see `sbom/README.md`):
```bash
python -m sbom.generate_sbom
```

Run the MCP server for an AI client (the model may only name files under `--root`; the human approves each payload through the client):
```bash
python -m cli.main serve --root ~/Documents/private --sandboxed
# --consent auto  is for trusted pipelines only (operator flag; the model cannot set it)
```

Measure leakage on held-out synthetic documents:
```bash
python -m eval.recall_benchmark --set v3 --names unseen -n 80
```

## Repository layout

```
privacy_engine/
  parser.py              CSV/text/PDF parsing
  ocr.py                 Scanned-document OCR (pytesseract, optional)
  injection_guard.py     Strips instruction-like text from documents before detection
  logging_safety.py      Prevents raw PII from leaking into DEBUG logs (real finding — see ARCHITECTURE.md)
  detectors/
    pii_detector.py       Presidio/spaCy NER-based detection
    structured_detector.py Regex + checksum detection (account numbers, cards, IDs)
    contextual_detector.py Field-name/header-aware detection
  pseudonymizer.py        Encrypted, session-scoped pseudonym vault
  generalizer.py           Amount/date bucketing for row-tier queries
  aggregator.py            Query tier classification + local computation
  engine.py                Orchestrates the full pipeline

consent_layer/
  preview.py              Shows the user the exact payload before it's sent

mcp_server/
  server.py                MCP server: one tool, private_summary(file_path, query); consent via elicitation

sandbox/
  network_guard.py          Python-level outbound network blocking (always on; bypassable by raw syscalls)
  os_sandbox.py             Linux sandbox: namespaces + filesystem jail + dropped caps + rlimits + seccomp denylist — opt-in via --sandboxed
  seccomp_exec.py           Raw-BPF seccomp filter + exec wrapper (x86_64)
  README.md                 What each layer does and doesn't isolate; WASM/gVisor not built

sbom/
  generate_sbom.py           Transitive-closure SBOM + exact-version lock generator
  README.md                  Scope and limitations (no artifact hashes, not schema-validated)

cli/
  main.py                   `privacy-mcp setup / process / serve`

security_tests/
  test_engine.py             80 tests, one per specific threat or bug found while building this
  test_mcp_server.py         15 tests driving the server with a real stdio MCP client
  test_credentials.py        credential/secret redaction
  test_sandbox_hardening.py  seccomp + rlimit probes from inside the jail
  test_recall.py             detector regressions + held-out benchmark gate
  test_sbom_sync.py          SBOM/lock stay in sync with the environment

eval/
  recall_benchmark.py        Held-out recall benchmark (3 template sets, seen/unseen names)

sample_data/
  bank_statement.csv          Sample documents across 13+ domains and 6 file formats
```

## Known limitations (stated plainly, not hidden)

- Kernel-level isolation exists but is opt-in (`--sandboxed`, Linux only):
  no network, own PID/IPC/UTS namespaces, a filesystem jail (the worker
  sees only its input file), dropped capabilities, scrubbed environment.
  Rlimits and a seccomp denylist are applied (x86_64). It can't stop a
  kernel exploit, has no cgroup pid limit, and WASM/gVisor aren't built — see `sandbox/README.md`. The
  default path still has only the Python-level network guard.
- Over MCP, consent is requested via the client's elicitation UI, which the
  client renders (a hostile client can misrepresent it); the server fails
  closed if the client cannot elicit.
- Recall on REAL documents is unmeasured; on synthetic held-out sets roughly
  0-2% of values still leak (`python -m eval.recall_benchmark`), and rare
  person names are the weakest class.
- Detection will never be 100% accurate (see `docs/ARCHITECTURE.md` findings
  #4, #6, #10-11) — the consent screen is the intentional final backstop, not a
  gap being chased to zero.
- No differential-privacy / formal anonymization guarantee — generalization
  (bucketing) is a heuristic mitigation for linkage attacks, not a proof.
- No reproducible builds / signed releases / independent audit yet; the SBOM
  is transitive but has no artifact hashes.

## Security testing

```bash
python -m pytest security_tests/ -v
```

Each test class maps to a specific row in the spec's threat model
(section 13) or to a specific bug found during development — see
`docs/ARCHITECTURE.md` for the "real findings" section, which documents
twenty-eight genuine issues found and fixed while actually running this
end-to-end (not just reviewing it on paper). Findings #1-14 were all
reactive — one domain tested, one gap found, one fix added. Finding #15
replaced a chunk of that reactive pattern with proactive generic
catch-all rules (a generic ID-label pattern, a broadened name-role
trigger list), validated against three domains never seen during
development — real estate, travel booking, government/immigration forms
— with zero domain-specific rules added for any of them. Findings #16-17
are the Phase 2 additions (Excel/Word input, persistent vault), and
#18-22 are the first Phase 3 steps (PDF prose/table separation using
bounding boxes, a direct-dependency SBOM, a Linux namespace sandbox with a
filesystem jail, and an OCR-damaged-name leak found along the way) — each with its own real
bug found and fixed while building it, not just a feature added cleanly.
