# Mapping rules and selection algorithm

This is the authoritative rulebook. Read it before producing any suggestion.

## The core principle: map the root cause

CWE describes **weaknesses** — the flaws in code, design, or architecture that *can lead to*
vulnerabilities. Map to the **root-cause weakness**, i.e. the earliest/primary mistake, not:

- the **impact / consequence** (e.g. "information disclosure", "remote code execution" — those are
  outcomes, map the flaw that caused them), nor
- the **attack vector / technique** (e.g. "the attacker sent a crafted packet"), nor
- a **symptom** several layers downstream of the real defect.

When a vulnerability is a **chain** (weakness A enables weakness B enables the impact), the primary
CWE is normally the **first, root-cause link** that a fix would remove. Note the chain in the
output, but recommend the primary.

## Mandatory rules (hard constraints — never violate)

A suggested CWE **MUST**:

1. **Be a Weakness**, never a **Category**, never a **View**, never a **deprecated/obsolete** entry.
   - Categories (entry type `Category`) group weaknesses and are **Prohibited** for mapping.
   - Views (entry type `View`, e.g. `CWE-1003`, `CWE-699`, `CWE-1000`) are organizational, never a mapping target.
2. **Be abstraction `Base` or `Variant`.** **Never `Pillar`. Never `Class`** (see the one narrow
   exception below).
   - `Pillar` is always too abstract and is always Mapping-**Discouraged**.
   - `Class` is language/technology-independent and almost always has a better, more specific
     descendant; most Classes are Discouraged.
3. **Have Mapping Usage `Allowed` or `Allowed-with-Review`.** **Never `Discouraged`. Never
   `Prohibited`.** Read the `MappingNotes` of the chosen entry and confirm.
4. **Match the environment.** Do not suggest a software-only CWE for a hardware root cause, or a
   Variant tied to a language/technology that is not present.

Do not inspect, display, or use the CWE `Status` field; it is not maintained consistently.
Reject deprecated or obsolete entries through their Mapping Usage and explicit
`DEPRECATED:`/`OBSOLETE:` name markings.

### The only exception for Class
A `Class` may be suggested **only if all** of these hold, and you must label it explicitly as a
fallback:
- no `Base`/`Variant` descendant accurately describes the root cause (genuinely novel/under-modeled weakness), **and**
- the Class's own Mapping Usage is `Allowed` or `Allowed-with-Review` (not Discouraged), **and**
- you state in the output that this is a Class-level fallback and confidence is reduced.

`Pillar`, `Category`, `View`, `Deprecated` have **no** exception — never suggest them.

## Variant vs. Base — how to choose

- Choose **Variant** when the root cause is specific to, and the environment actually uses, a
  particular **language, technology, platform, protocol, or hardware** (e.g. CWE-121 Stack-based
  Buffer Overflow for a C stack buffer; CWE-89 is a Base but CWE-564 SQL Injection: Hibernate is a
  Variant for that stack).
- Choose **Base** when the weakness is real and specific but **not bound** to one technology present
  here, or when no fitting Variant exists.
- A Variant is only correct if its `Applicable Platforms` include the environment. Otherwise drop to
  the parent Base.

## Staged search order (apply in this sequence)

Search stage by stage; stop as soon as a stage yields a **rule-compliant Base/Variant that
accurately names the root cause**. Record the stage — earlier stages win ties.

### Stage 1 — Domain-specific view
Search the CWE view that matches the environment class determined from the question bank:
- **Hardware / silicon / firmware root cause** → `CWE-1194` (Hardware Design).
- **General software** → `CWE-699` (Software Development).
- **Language / technology / framework-specific** → the matching language or technology view, or an
  applicable standard/industry view (OWASP, etc.) — see `references/views.md`.
Prefer a candidate found here because it is scoped to the right domain.

### Stage 2 — View CWE-1003 (NVD simplified mapping)
If Stage 1 produces no compliant, accurate Base/Variant, search **`CWE-1003`**, the view NVD uses
for published-vulnerability mapping. It is deliberately a curated, mostly-mappable set.

### Stage 3 — Full CWE corpus
Only if Stages 1–2 fail, search the entire program via **`CWE-1000`** (Research Concepts, the full
DAG) and the complete weakness list. Still apply **every** mandatory rule.

## Resolving an abstract or non-mappable hit to a mappable one

If your best conceptual match is a Pillar/Class, a Category, or a Discouraged/Prohibited entry:
1. Read its `MappingNotes.Suggestions` — CWE often names the better, more specific entries to use
   instead. Prefer those.
2. Otherwise walk **descendants within the current view** (`ChildOf`/`ParentOf` via the API
   `descendants` endpoint, or `cwe_tools.py descend <id> --view <v>`) to enumerate candidate
   Base/Variant entries, and pick the one the user's answers point to.
3. Re-check the picked entry against all mandatory rules before output.

## Decision checklist (run before emitting a recommendation)

- [ ] Names the **root cause**, not impact or vector.
- [ ] Abstraction is **Base** or **Variant** (or a clearly-labeled Class fallback meeting the exception).
- [ ] **Not** a Pillar, Category, View, or Deprecated entry.
- [ ] Mapping Usage is **Allowed** or **Allowed-with-Review** (verified in `MappingNotes`).
- [ ] Applicable Platforms are consistent with the environment (esp. for Variants).
- [ ] Stage recorded; earlier stage chosen when two candidates tie.
- [ ] Chain noted and **primary** link recommended, if applicable.
- [ ] CWE version stated.
