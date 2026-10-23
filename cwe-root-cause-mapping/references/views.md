# CWE views and choosing the Stage-1 view

A **view** is a slice of the CWE corpus. It is **never a mapping target** — it only scopes *where*
you search. The staged search uses a domain-specific view first, then CWE-1003, then CWE-1000.

Always verify a view exists and inspect its members against the **live** release:
`GET https://cwe-api.mitre.org/api/v1/cwe/view/<id>`, or on the site at
`https://cwe.mitre.org/data/definitions/<id>.html`. View numbers and membership change between
releases; do not treat the list below as frozen — discover the current set of views from the API
(`cwe/view/all`) or the "Views" index on the CWE site when in doubt.

## High-confidence, stable views

| View | Name | Use as Stage-1 when… |
|------|------|-----------------------|
| **CWE-1194** | Hardware Design | Root cause is in hardware, silicon, or firmware. |
| **CWE-699** | Software Development | General software root cause with no more-specific view. |
| **CWE-1000** | Research Concepts | (Stage 3) The full DAG across all abstractions — the exhaustive search space. |
| **CWE-1003** | Weaknesses for Simplified Mapping of Published Vulnerabilities | (Stage 2) The NVD mapping view; curated, mostly-mappable Base/Class entries. |

## Other useful views (verify against the live release before relying on membership)

These exist as common organizing or standards views; confirm the id/name/membership via the API, as
numbering evolves:

- **Concept / architecture:** CWE-1008 Architectural Concepts.
- **OWASP-aligned:** the current "Weaknesses in the OWASP Top Ten" view (e.g. CWE-1344 for the 2021
  edition) — good Stage-1 scope for web-application findings.
- **Industry / standards:** CISQ quality-measure views; SEI CERT coding-standard views; CISA/ICS and
  automotive/industrial views. Pick one when the finding is governed by that standard or domain.
- **Language/technology scoping:** when a finding is tightly bound to a single language or technology,
  you can also scope the search by filtering candidate weaknesses whose **Applicable Platforms**
  include that language/technology, rather than relying on a dedicated view.

## How to pick the Stage-1 view (decision order)

1. **Hardware/firmware root cause?** → `CWE-1194`.
2. **Governed by a specific standard/domain** the user named (OWASP web, CERT C, an industrial/ICS or
   automotive standard)? → that standard's view, if it has mappable members that fit.
3. **Bound to one language/technology** with a dedicated view or clear Applicable-Platforms filter? →
   use that scoping.
4. **Otherwise general software** → `CWE-699`.

If the chosen Stage-1 view yields no rule-compliant Base/Variant that accurately names the root
cause, move to Stage 2 (`CWE-1003`), then Stage 3 (`CWE-1000` / all weaknesses). See
`references/mapping-rules.md`.

## Caution

- Members of a view include **Categories** and sometimes the **view/pillar** scaffolding itself.
  Those are **not** suggestable — the mandatory rules still apply to everything you find in any view.
- A weakness can belong to several views; prefer the entry that is a **Base/Variant** and
  **Mapping-Allowed**, regardless of how many views list it.
