# Verification — compliance-aiops

## Response integrity — v0.15.4 (2026-12-29)

Track read failures per SQLite query through events, reports, bundles and exports. Preserve usable evidence from other sources. Failed reads cannot attest to a contiguous or empty history.

Local regressions in `tests/test_response_integrity.py` exercise real SQLite fixtures. No new live deployment verification is claimed. These checks cover the tested paths and do not validate every upstream response schema.

References include [Python SQLite read-only URI](https://docs.python.org/3/library/sqlite3.html#how-to-work-with-sqlite-uris). The decision to require data for a JSON read is a client contract.

`compliance-aiops` is unusual in this product line: it is **not a platform
wrapper**. It has no external API, no network calls, and no platform
credentials. Its only inputs are on-disk `audit.db` files, opened **read-only**.

That means there is no "live cluster" to verify against — and no reason to defer
verification. Everything this tool claims is **offline and deterministic**, and
can therefore be verified completely on a laptop with no infrastructure at all.

This document defines what a full verification run covers and the criteria for
recording it as verified. It is deliberately checklist-shaped so the result is
reproducible and auditable — not a subjective "seems fine".

## What the test suite already guarantees

- Every module imports; the CLI builds; every MCP tool carries the
  `@governed_tool` harness marker (`tests/test_smoke.py`).
- **Synthetic audit DBs are built through the real governance-harness
  `AuditEngine`** — not hand-written SQLite — so the schema under test is the
  schema the sibling tools actually write.
- A **golden reproducible `chainHead`** is asserted: the same (framework,
  period, sources) produces a byte-identical chain head across runs.
- **Tamper tests** confirm detection: mutating a record, reordering records, and
  deleting a row are each caught by `verify_bundle` / `verify_source_chain`.
- Row-id gap detection flags deletions in a source trail.
- Framework mapping produces the documented `strong` / `partial` evidence
  strength per control, and `gap_analysis` emits the caveat rather than
  overclaiming.
- Synthetic `pending` and `unknown` audit outcomes remain visible in exception
  reports and count as outcome-undetermined in change-approval coverage; neither
  is treated as a confirmed failed write. This verifies reporting semantics,
  not the outcome of any live upstream change.
- Bundle export paths are **restricted** — a traversal attempt in an export path
  is refused.

What the suite does **not** by itself establish: that the tool behaves correctly
against the **real, accumulated** audit trails of the other AIops tools on a
machine that has actually been used. That is what the run below adds.

## Prerequisites for a full run

No infrastructure. You need:

- A machine with **at least two** sibling AIops tools that have genuinely been
  used, so `~/.*-aiops/audit.db` files contain real accumulated activity —
  including at least one **high-risk** operation with a named approver and at
  least one **failed** operation (`status=error`).
- If you have no such history, generate it: run any sibling tool's `doctor`, a
  read, and one approved governed write, then a deliberately failing write.

```bash
uv tool install compliance-aiops
compliance-aiops init      # org name, optional signing key, encrypted store
```

## Verification checklist

Tick every box. A box that cannot be ticked is a verification gap — record it,
do not silently pass.

### 1. Discovery and connectivity
- [ ] `compliance-aiops doctor` → all green (config, source discovery, and the
      optional signing key).
- [ ] `compliance-aiops report sources` → **every** sibling tool with an
      `audit.db` on the machine is listed, with a plausible event count and date
      range. A silently missing source is the most damaging failure mode this
      tool has — it would produce a confidently incomplete bundle.
- [ ] Set `COMPLIANCE_AIOPS_HOME` to a temp dir and re-run → sources and bundles
      follow the relocated home (no hardcoded real `$HOME`).

### 2. Reads over real accumulated trails
- [ ] `query_audit_events` → returns real rows with populated tool, status,
      risk tier, approver, and timestamp fields.
- [ ] `activity_timeline` → the shape of real activity, with no crash on a
      source whose schema is at a different harness version.
- [ ] `compliance-aiops report approvals` → the high-risk operation you ran shows
      up **with its approver and rationale**.
- [ ] `compliance-aiops report exceptions` → operations lacking an approver or
      rationale are listed, and the deliberately failed operation is present
      with `status=error`.
- [ ] `compliance-aiops report coverage soc2` (and `hipaa`, `pci_dss`, `gdpr`) →
      coverage numbers are non-zero where activity exists and honestly zero
      where it does not.
- [ ] `compliance-aiops report gaps <framework>` → each gap carries its caveat
      and remediation hint; `partial`-strength controls are labelled `partial`,
      never silently promoted to `strong`.
- [ ] `control_evidence` on one control → the returned **reproducible query**,
      run by hand, yields the same population as the coverage number claims.

### 3. Determinism — the core claim
- [ ] `compliance-aiops bundle generate soc2 --since X --until Y` twice over the
      **same** sources and period → **identical `chainHead`** both times.
- [ ] The same generation on a **different machine** with the same source files
      copied in → still the same `chainHead` (proves no host-dependent input
      leaked into the chain).
- [ ] Reordering unrelated activity outside the period does **not** change the
      `chainHead`.

### 4. Tamper detection — the second core claim
- [ ] `compliance-aiops bundle verify <path>` on an untouched bundle → passes and
      reports the matching `chainHead`.
- [ ] Edit one character in a record inside a copied bundle → `bundle verify`
      **fails** and identifies the break.
- [ ] Delete a row from a **copy** of a source `audit.db`, then
      `verify_source_chain` → the **row-id gap is flagged**. (Copy — never mutate
      a real trail.)
- [ ] `sign_bundle` then `bundle verify` → the HMAC signature validates; corrupt
      the signature → verification fails.

### 5. Read-only guarantee
- [ ] After a full run, every source `audit.db` is **byte-identical** to before
      (compare SHA-256 hashes taken before and after). This is the tool's
      strongest safety claim — verify it by hash, not by assumption.
- [ ] The only files written anywhere are under `~/.compliance-aiops/`
      (bundles + this tool's own audit.db). Confirm with a filesystem diff.
- [ ] `export_bundle` with a traversal path (`../../etc/x`) → refused.

### 6. Audit is unbypassable
- [ ] Run a bundle op over MCP and the same op over the CLI; confirm **both**
      land a row in `audit.db`, and that `COMPLIANCE_AUDIT_APPROVED_BY` /
      `COMPLIANCE_AUDIT_RATIONALE`, when set, appear on the row (recorded, never
      required — the skill authorizes nothing).
- [ ] This tool's own operations are audited to
      `~/.compliance-aiops/audit.db` — i.e. the evidence tool is itself
      auditable, and a later bundle can include its own activity.
- [ ] A tight generation loop trips the runaway budget guard.

### 7. Unattended path
- [ ] `compliance-aiops bundle schedule soc2 --cron "0 2 * * 1" --period 7d --sign`
      → emits a `cronLine` and **writes nothing** (confirm with a filesystem
      diff).
- [ ] Run the emitted command by hand in a **clean environment** with only
      `COMPLIANCE_AIOPS_MASTER_PASSWORD` and `COMPLIANCE_AIOPS_HOME` set → a
      signed bundle is produced non-interactively.

### 8. Cleanup
- [ ] Remove the test bundles; confirm `compliance-aiops bundle list` is clean
      and no source trail was touched.

## OSCAL export ✅ — validated against the published NIST schema (2026-08-11)

The conformance claim is checked, not asserted. `scripts/validate_oscal.py`
generates a document for **every** framework from a synthetic bundle that
exercises both statuses, both evidence strengths, a truncated scan and a signed
seal, and validates each against NIST's own
`oscal_assessment-results_schema.json` from the **OSCAL v1.2.3** release:

```
curl -sLO https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_assessment-results_schema.json
python scripts/validate_oscal.py oscal_assessment-results_schema.json
# ok hipaa / pci_dss / soc2 / gdpr / iso27001 / djcp_l3 — ALL VALID
```

Two mechanical adjustments are made to the schema first, both reported in the
script's output so they cannot hide a failure: nested `$id` values of the form
`#/definitions/…` are removed (they re-base `$ref` resolution and make every
reference unresolvable under a standards-compliant 2020-12 resolver), and the
single ECMA-262 `\p{L}`/`\p{N}` pattern is translated into equivalent Python
character classes, since Python's `re` cannot compile Unicode property escapes.
The translation is faithful — letters stay letters, digits stay digits — not a
relaxation.

**That first validation run found two real defects**, which is the point of
running it: parenthesised and digit-initial control ids (`164.312(a)(1)`, `10.2`)
are not legal OSCAL tokens, and neither is a prop name containing a colon
(`source-sha256:proxmox`). Both are fixed, and a unit test now asserts that every
prop name and control id in a generated document is a legal token.

Also verified end to end against a real sealed bundle (synthetic audit DB →
`bundle generate hipaa` → `bundle export --format oscal`):

- the **written file** validates against the schema, not only the in-memory dict;
- re-exporting the same bundle is **byte-identical** (v5 UUIDs derived from the
  chain head);
- `import-ap`'s fragment href resolves to a real back-matter resource;
- derived ids keep their native counterpart reachable
  (`hipaa_164.312-a-1` ← `164.312(a)(1)`).

Not verified, and worth stating plainly:

- **No third-party OSCAL consumer has ingested these documents.** Schema-valid is
  not the same as "your GRC platform accepts it"; tools apply their own profiles
  and required-extension rules on top.
- **Control ids are not resolved against an imported OSCAL catalog.** Nothing here
  fetched NIST 800-53 or any other catalog, so the identifiers are this tool's
  framework-native ones (derived into legal tokens). A consumer must map them.

## Criteria to consider this tool verified

Record `compliance-aiops` as verified **only when all of the following hold**:

1. Every box above is ticked, on real accumulated audit trails from at least two
   sibling tools — not on synthetic fixtures alone.
2. Section 3 (determinism) passed **across two machines**, and section 5
   (read-only) passed by **hash comparison**.
3. Any schema-version or field-shape mismatch found against a real sibling trail
   is fixed **and covered by a test**, so the suite cannot regress it.
4. The run is written up in this repo's release notes with the date, the tool
   version, and which sibling tools' trails were used.

Note the scope of the claim even when fully green: this tool is
**tamper-EVIDENT, not tamper-PROOF**, and it produces **evidence, not
certification**. The source `audit.db` files remain the system of record. A
green checklist verifies that the tool reports faithfully — it does not make the
underlying audit trail authoritative.

## Notes for maintainers

- This is the **easiest tool in the line to verify** — no infrastructure, no
  credentials, no network. There is no good reason for it to carry verification
  debt.
- The two claims that actually matter are **determinism** (section 3) and
  **tamper detection** (section 4). If you only have an hour, do those.
- Always operate on **copies** of source trails when testing tamper detection.
- The verification story for the whole product line is tracked centrally; add
  this tool's result there so the verification-debt ledger stays accurate.

## Governance hardening — local synthetic verification (2026-10-30)

The shared governance tests exercise a durable `pending` row before a write, refusal when the audit DB cannot persist that row, a visible pending row after finalization failure, explicit reconciliation to `unknown`, async/preview parity, result minimization, and metadata-only telemetry with `AIOPS_WORKFLOW_ID`. The tests use a temporary SQLite DB and synthetic tools; they do not claim a new live upstream write was performed. Existing audit rows and rotated archives from earlier releases are not automatically scrubbed. A pending intent from another process is never auto-reconciled. On POSIX the rotation/intent lock spans processes; on Windows it currently protects only threads in this process.


## MCP execution outcome consistency — 2026-12-27

The shared adapter now executes the SDK tool callable once without result
conversion, waits for the original governed value to complete audit/undo,
then uses SDK metadata conversion and projects explicit execution errors or
outcomeUnknown into isError=true. Ordinary business lists or strings are not
classified by searching their content. Legacy list/text failures have internal
carriers; JSON shapes are retained. Unknown list failures add outcomeUnknown
and the existing verify-before-retry note to their error item. Audit keeps
summary-only error/unknown metadata and does not record false failure undo.
This corrects implementation of the existing outcome contract; no authorization
switch, approval gate, audit bypass or automatic retry was introduced.

The new test_mcp_execution_outcomes.py regressions fail against this repository's
pre-fix HEAD. They cover explicit unknown without an error field, null and
nested item-error successes, raw value compatibility and real stdio sessions.
A synthetic mutation checks durable pending intent before its one execution,
final audit status and no undo on failure. Synthetic failures use this tool's
own existing exception classification; no production requests or faults are
involved. Read-only previews have no uncertain-exception handler and skip that
specific case while still testing explicit unknown result projection. These
are local protocol tests, not newly claimed live platform acceptance.

Release validation for 0.15.2: 328 passed in 92.80s (0:01:32). Ruff, Bandit (zero Medium+)
and all five root gates passed. Fresh outside-checkout wheel installation with
site-packages imports and the resolved MCP SDK passed the outcome suite;
additional declared-return-schema regressions passed in source and installed
environments. This is local protocol evidence, not new live platform testing.


## CLI input and current documentation — 2026-12-29

The new `test_cli_secure_inputs.py` contract covers encrypted stdin storage,
hidden-prompt compatibility, legacy argv warnings on stderr, whitespace and
line-ending handling, bounded reads, and failure before password resolution
or storage for invalid inputs. These use synthetic credentials and isolated
stores; they add no live platform acceptance or production fault evidence.
The original credential path failed the new regressions before the correction.

Current installation examples and capability claims were reviewed separately
from historical verification records. Vendored governance source, platform
operations, authorization, risk levels, budgets and undo design are unchanged.
Full release validation and actual channel acceptance are recorded separately.

Release-candidate validation after the 0.15.3 bump: the locked full
suite passed (379 collected cases), Ruff passed, and Bandit reported zero
Medium-or-higher findings. A fresh outside-checkout installation of the built
wheel matched all Python source hashes and passed the MCP outcome tests.
All 35 tool suites and all five handbook gates passed for this batch.
