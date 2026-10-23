# Worked examples

These show the procedure end to end. They are illustrative; always verify ids and Mapping Usage
against the live release.

## Example 1 — simple mode

**Report:** "Login form reflects the `search` query parameter back into the HTML response without
encoding; a crafted value runs script in the victim's browser." Web app, no CVE.

1. Version: state the live CWE version.
2. Mode: simple.
3. Questions (A/B/C): root cause = untrusted input written into an HTML page without
   output-encoding/neutralization (not "script execution" — that's the impact). Environment = software,
   web application; language not decisive. Behavior = improper neutralization into an HTML context,
   reflected.
4. Stage 1 (view CWE-699, software): candidate **CWE-79** *Improper Neutralization of Input During Web
   Page Generation ('Cross-site Scripting')*.
5. Rules check (`check 79`): Abstraction **Base**, Usage **Allowed** → VALID. Not a reflected-XSS
   *Variant* because CWE models XSS variants by sink type, and Base CWE-79 is the precise root cause
   here; no technology-bound Variant is warranted.
6. Rejected alternatives: CWE-20 Improper Input Validation (Class, Discouraged — too abstract);
   CWE-74 Injection (Class); "information/script execution" impacts (not weaknesses).

**Output:** `CWE-79 — …('Cross-site Scripting')`, Base, Allowed, Stage 1 (CWE-699), Confidence High.

## Example 2 — verbose mode

**Report:** "CVE-XXXX-XXXX: heap buffer overflow in `libfoo` PNG chunk parser when `width*height`
exceeds an internal limit." C library.

1. Enrich: `nvd CVE-XXXX-XXXX` → description, references (patch commit), any NVD-assigned CWE (hint).
   Follow the patch: the fix adds an overflow check on `width*height` *before* the allocation, then the
   oversized value flows into a heap write.
2. Similar vulns: `keywordSearch` for comparable parser overflows → note they map to CWE-190 and/or
   CWE-787 depending on whether the primary flaw is the arithmetic or the write.
3. Questions D (chain): the **integer overflow** (CWE-190) in `width*height` is the **root cause**; it
   *precedes* the **out-of-bounds heap write** (CWE-787). This is a classic chain
   (CWE-680 Integer Overflow to Buffer Overflow models exactly this).
4. Environment: software, C. A C-specific Variant (e.g. CWE-121 stack overflow) does **not** fit — the
   write is on the heap and the primary mistake is arithmetic.
5. Rules check: **CWE-190** *Integer Overflow or Wraparound* — Base, Usage Allowed → VALID, and it is
   the **primary** link. CWE-787 is a valid secondary.

**Output:** Recommend **CWE-190** (Base, Allowed, primary root cause), note the chain
`CWE-190 CanPrecede CWE-787` (and the compound CWE-680 that names this pattern). Evidence: NVD CWE
hint, patch commit, 2–3 similar CVEs' mappings. Confidence High.

## Example 3 — resolving a too-abstract first instinct

**First instinct:** "This is an access-control bug → CWE-284."
- `check 284` → Pillar, Discouraged → **INVALID**.
- `descend 284 --view 1000` → enumerate Base/Variant descendants (e.g. CWE-862 Missing Authorization
  is a Class → still avoid; CWE-639 Authorization Bypass Through User-Controlled Key is a Base).
- Pick the Base that matches the answers (e.g. an IDOR → **CWE-639**), confirm `check 639` is
  Base + Allowed.
