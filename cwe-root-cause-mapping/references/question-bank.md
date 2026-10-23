# Question bank — eliciting the root cause

Ask only what you cannot already determine from the report or (verbose) from enrichment. Prefer a
few sharp questions over a long interrogation. Each group below states **what it disambiguates** and
**how the answer changes the mapping**.

Present questions in plain language; offer example answers when the user may not know the vocabulary.

## A. Separate root cause from impact and vector (ask first — most important)

1. **What, concretely, was done wrong in the code or design?** (The flaw itself — e.g. "user input
   was put into an SQL string without parameterization", "a length field was trusted without
   bounds-checking".)
2. **What does an attacker achieve by exploiting it?** (The impact — RCE, data disclosure, DoS,
   privilege escalation. *Used only to sanity-check, never as the mapping target.*)
3. **How is it triggered?** (The vector — crafted input, malicious file, race, physical access.
   *Context only.*)

→ Map on the answer to **#1**. If #1 is unclear, the mapping cannot be trusted — keep digging
(verbose mode: follow the patch/commit).

## B. Environment class (drives Stage-1 view and Variant-vs-Base)

4. **Is the root cause in hardware/silicon/firmware, or in software?**
   - Hardware/firmware → Stage 1 view = **CWE-1194**.
   - Software → Stage 1 view = **CWE-699** (or a more specific view from C/D below).
5. **What language / technology / framework / protocol is the flawed code written in or using?**
   (e.g. C, Java, Python, SQL/Hibernate, a web framework, TLS, a specific chip family.)
   → Enables choosing a **Variant** and a language/technology-specific Stage-1 view when one exists.
6. **What component and layer?** (kernel/driver, web app, parser, auth service, crypto routine,
   deserializer, memory allocator, bootloader …)
   → Narrows to the right weakness family.

## C. The specific behavior (narrow within a family)

Pick the sub-questions that fit the suspected family:

- **Injection / neutralization** (XSS, SQLi, command, path, template, LDAP…):
  *Which interpreter/sink receives the untrusted data, and in what output/context?*
- **Memory safety:** *Read or write? Out-of-bounds, use-after-free, double-free, null deref,
  type confusion, uninitialized? Stack or heap?*
- **Access control / authz:** *Missing check, wrong check, confused deputy, IDOR, path traversal to
  resources, privilege management?*
- **Authentication / session / credentials:** *Missing auth, weak/guessable, improper verification,
  session fixation, hardcoded credentials?*
- **Cryptography:** *Weak/broken algorithm, missing encryption, bad randomness, improper
  certificate/signature validation, key management?*
- **Input / data handling:** *Validation vs. neutralization vs. encoding; integer overflow/wraparound;
  improper type conversion; deserialization of untrusted data?*
- **Concurrency:** *Race condition, TOCTOU, improper locking?*
- **Resource lifecycle:** *Missing release / leak, improper init, improper shutdown, uncontrolled
  consumption?*
- **Information exposure:** *What is exposed, through what channel, and due to what mistake?*
  (Map the mistake, e.g. logging secrets, verbose errors — not "information disclosure" itself.)

## D. Chain vs. single weakness

7. **Does one flaw enable another?** (e.g. an integer overflow that then causes a buffer overflow; a
   path traversal that then enables arbitrary file write.)
   → Identify the **primary (earliest) link** — that is the recommended CWE. Record the chain
   (`CanPrecede`/`CanFollow`) in the output.
8. **Must several conditions co-occur for the vulnerability to exist?** → May be a **Composite**
   (e.g. CWE-384 Session Fixation); the Composite can be the correct answer.

## E. Provenance (verbose mode, optional but valuable)

9. **Is there a CVE, GHSA, or OSV id, a vendor advisory, or a patch/commit?**
   → Lets you enrich (NVD/OSV/GitHub) and inspect the actual fix, which usually reveals the true root
   cause and lets you compare against similar vulnerabilities' CWE assignments.

## Turning answers into a search

- B.4/B.5 → choose the **Stage-1 view** and decide **Variant vs. Base**.
- A.1 + C → choose the **weakness family** and the specific entry.
- D → set the **primary** vs. secondary and note chains.
- Then run the staged search and the mandatory-rule filter in `references/mapping-rules.md`.
