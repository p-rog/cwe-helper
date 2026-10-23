# CWE program structure and the fields to reason over

Understand this before mapping. CWE (Common Weakness Enumeration) is a community-maintained
dictionary of software and hardware **weaknesses**, published by MITRE and released a few times a
year (check the live version — see `data-sources.md`). It is organized as a directed acyclic graph.

## Entry types

| Type | Mappable? | Notes |
|------|-----------|-------|
| **Weakness** | Yes, if Base/Variant and Usage Allowed | The only valid mapping targets. |
| **Category** | **Never** | A grouping of weaknesses by a shared theme. Always Mapping-**Prohibited**. |
| **View** | **Never** | A perspective/slice of the corpus (e.g. 1003, 699, 1000). Organizational only. |
| **Deprecated** | **Never** | Replaced or withdrawn; do not use. |

## Abstraction levels (weaknesses only)

From most abstract to most specific:

| Abstraction | Suggest it? | What it is | Example |
|-------------|-------------|------------|---------|
| **Pillar** | **Never** | The most abstract weakness, a top-level theme. | CWE-284 Improper Access Control; CWE-664 Improper Control of a Resource Through its Lifetime; CWE-707 Improper Neutralization; CWE-682 Incorrect Calculation. |
| **Class** | **Avoid** (narrow fallback only) | Weakness independent of any language/technology. | CWE-20 Improper Input Validation; CWE-200 Exposure of Sensitive Information; CWE-119 Improper Restriction of Operations within Bounds of a Memory Buffer. |
| **Base** | **Preferred** | Specific enough to imply detection and mitigation methods, still fairly technology-neutral. | CWE-79 XSS; CWE-89 SQL Injection; CWE-787 Out-of-bounds Write; CWE-416 Use After Free. |
| **Variant** | **Preferred (when tech matches)** | Tied to a particular language, technology, or platform. | CWE-121 Stack-based Buffer Overflow; CWE-134 Use of Externally-Controlled Format String (as applied); CWE-564 SQL Injection: Hibernate. |
| **Compound** | Case-by-case | A **Chain** (one weakness leads to another, e.g. CWE-680 Integer Overflow to Buffer Overflow) or a **Composite** (several must co-occur, e.g. CWE-384 Session Fixation). Map the primary root cause; a Composite may itself be the right answer when the co-occurrence is the point. |

`Structure` field distinguishes `Simple` vs `Composite`/`Chain`.

## Mapping Usage (the `MappingNotes.Usage` field) — the decisive filter

MITRE tags every entry with a vulnerability-mapping usage label:

| Usage | Meaning | Use for a suggestion? |
|-------|---------|-----------------------|
| **Allowed** | Appropriate to map a vulnerability here. | Yes. |
| **Allowed-with-Review** | Usable, but read the Mapping Notes and confirm it truly fits. | Yes, after confirming. |
| **Discouraged** | Too abstract / better descendants exist (most Pillars, many Classes, e.g. CWE-20, CWE-200). | **No.** |
| **Prohibited** | Not a valid mapping target (all Categories, Views, Deprecated). | **No.** |

`MappingNotes` also carries **`Rationale`**, **`Comments`**, and **`Suggestions`** (a list of more
appropriate CWEs when this one is Discouraged/Prohibited) — use `Suggestions` to redirect to a
better entry.

## Fields to reason over (and why)

When picking among surviving candidates, weigh these fields from the weakness JSON/XML:

- **Name / Description / Extended Description** — the primary semantic match to the root cause.
- **Abstraction / Structure** — enforce Base/Variant; detect chains/composites.
- **MappingNotes (Usage / Rationale / Suggestions)** — eligibility and redirection. **Always read.**
- **Applicable Platforms** (`Language`, `Technology`, `Operating_System`, `Architecture`) — must be
  consistent with the environment; decisive for Variant vs. Base.
- **Modes of Introduction** — the lifecycle phase (Architecture/Design, Implementation, …) where the
  mistake is made; aligns the CWE with *where* the root cause lives.
- **Common Consequences** — sanity-check that the weakness's typical impacts match the reported one
  (but remember: match on cause, not impact).
- **Observed Examples** — real CVEs CWE lists for this entry. If they closely resemble the
  vulnerability in hand, that is strong evidence.
- **Alternate Terms** — reconcile vendor/report terminology with CWE naming.
- **Related Weaknesses** (`ChildOf`, `ParentOf`, `CanPrecede`, `CanFollow`, `PeerOf`, `Requires`) —
  navigate to a better abstraction and reconstruct chains to find the primary.

## Views you will use

- **CWE-1000 Research Concepts** — the full DAG across all abstractions; Stage 3 search space.
- **CWE-699 Software Development** — software-oriented organization; Stage 1 for general software.
- **CWE-1194 Hardware Design** — hardware/silicon/firmware; Stage 1 for hardware.
- **CWE-1003** — Weaknesses for Simplified Mapping of Published Vulnerabilities; the NVD view and
  Stage 2 search space.

See `references/views.md` for the fuller catalog and how to pick the Stage 1 view.
