# cwe-root-cause-mapping

An agent **skill** that maps a reported vulnerability (CVE, bug report, finding, or pentest result)
to the single most accurate **CWE weakness**, chosen by its **root cause**.

It enforces hard rules drawn from MITRE's own vulnerability-mapping guidance:

- **Never** suggest a top-level entry — no **Pillar**, no **Class** (except a clearly-labeled
  last-resort fallback), no **Category**, no **View**, no **Deprecated** entry.
- **Always** land on a **Base** or **Variant** weakness whose **Mapping Usage** is *Allowed* or
  *Allowed-with-Review*.
- Prefer a **Variant** when the root cause is bound to a language/technology/platform/hardware that is
  actually present; otherwise a **Base**.
- Search a **domain-specific view first** (e.g. Hardware `CWE-1194`, Software `CWE-699`), then
  **`CWE-1003`** (the NVD view), then the **full corpus** (`CWE-1000`).
- Map the **root cause**, not the impact or the attack vector; for chains, recommend the **primary**
  link.

## Two modes

- **simple** — decide from the user's answers to a structured question bank plus live CWE content.
- **verbose** — also enrich from **NVD**, **OSV.dev**, **GitHub Advisories**, and linked references,
  compare against **similar vulnerabilities and their assigned CWEs**, then weigh that evidence.

## Layout

```
cwe-root-cause-mapping/
├── SKILL.md                     # entry point: modes + 8-step workflow + output format
├── references/
│   ├── mapping-rules.md         # the mandatory rules + staged selection algorithm
│   ├── cwe-structure.md         # abstraction levels, entry types, fields to reason over
│   ├── question-bank.md         # questions that elicit the root cause
│   ├── views.md                 # view catalog + how to pick the stage-1 view
│   ├── data-sources.md          # CWE REST API, NVD, OSV.dev, GitHub endpoints/fields
│   └── examples.md              # worked end-to-end examples
└── scripts/
    └── cwe_tools.py             # stdlib-only helper (check eligibility, walk views, enrich)
```

## Install

**Claude Code** — copy the `cwe-root-cause-mapping/` directory into either:
- `~/.claude/skills/` (available in every project), or
- `<your-repo>/.claude/skills/` (shared with your team via the repo).

Then invoke it by asking, e.g. *"map this CVE to a CWE"* / *"/cwe-root-cause-mapping"*, or let the
model trigger it from the description.

**Claude Agent SDK / other agents** — point your agent's skill/tool loader at this directory, or
inline `SKILL.md` as system guidance and ship `scripts/cwe_tools.py` alongside.

## The helper script

Dependency-free (Python standard library only). Run isolated:

```bash
python3 -I scripts/cwe_tools.py version                 # live CWE release version
python3 -I scripts/cwe_tools.py check 284               # is CWE-284 a valid mapping target? (no — Pillar)
python3 -I scripts/cwe_tools.py descend 284 --view 1000 # mappable Base/Variant descendants
python3 -I scripts/cwe_tools.py nvd  CVE-2021-44228     # NVD enrichment (verbose mode)
python3 -I scripts/cwe_tools.py osv  GHSA-xxxx-xxxx-xxxx
python3 -I scripts/cwe_tools.py ghsa GHSA-xxxx-xxxx-xxxx
python3 -I scripts/cwe_tools.py --xml ./cwec_latest.xml check 79   # offline, from the CWE XML
```

If the CWE REST API is unreachable, download the XML corpus from
<https://cwe.mitre.org/data/downloads.html> and use `--xml`.

## Data sources

- **CWE** — MITRE CWE REST API (`https://cwe-api.mitre.org/api/v1/`) and the XML download. CWE is
  released a few times a year; the skill checks the live version each run.
- **NVD** — `https://services.nvd.nist.gov/rest/json/cves/2.0`
- **OSV.dev** — `https://api.osv.dev`
- **GitHub Advisories** — `https://api.github.com/advisories`

CWE™ is a trademark of The MITRE Corporation. This skill is an independent helper and is not affiliated
with or endorsed by MITRE.
