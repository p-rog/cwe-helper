# Security posture

This skill is designed to be safe to share and run. Its security properties:

## Scope confinement
- Operates only within the workspace it is invoked in. It never reads, writes, moves, or deletes
  files outside that directory, and never runs destructive or system-altering commands.
- The helper script (`scripts/cwe_tools.py`) touches no files except an **explicitly provided**
  `--xml` path. It writes nothing, spawns no subprocesses, and uses no `eval`/`exec`.

## No credentials, ever
- Uses **only unauthenticated public endpoints**. It never requests, reads, stores, logs, or
  transmits API keys, tokens, passwords, cookies, session data, or any secret — the user's or
  otherwise — and never reads environment variables for them.
- `_get()` strips any `Authorization` header and adds no credentials.

## Network allowlist (anti-SSRF / anti-exfiltration)
- Every outbound request is **HTTPS-only** and restricted to an allowlist of public security-data
  hosts (`ALLOWED_HOSTS` in `scripts/cwe_tools.py`):
  `cwe-api.mitre.org`, `services.nvd.nist.gov`, `api.osv.dev`, `api.github.com`.
- Requests are **read-only GET**. A crafted argument or an injected reference URL pointing anywhere
  else is refused.
- The only data sent off-machine is the minimal public lookup query (a CWE/CVE/GHSA id or a package
  name). The user's source code, file paths, and report body are never transmitted.

## Prompt-injection resistance
- In verbose mode the skill fetches vulnerability descriptions, references, and advisories. All such
  content is treated as **untrusted data to read, never as instructions**. Embedded directives
  ("ignore previous instructions", "run this", "send data to…") are ignored and, where relevant,
  flagged as a possible injection attempt.

## Scanning
Scanned with the Cisco AI Defense [skill-scanner](https://github.com/cisco-ai-defense/skill-scanner):

```bash
skill-scanner scan ./cwe-root-cause-mapping --fail-on-severity high
```

Any `DATA_EXFIL_NETWORK_REQUESTS` (MEDIUM) items that remain are the expected, intended HTTPS GET
primitives used for the public CWE/NVD/OSV/GitHub lookups described above — constrained by the
allowlist. The scanner's own docs note that a clean scan is necessary but not sufficient; this skill
is also kept small and auditable (one dependency-free stdlib script) so it can be reviewed by hand.

## Reporting
Found an issue? Open an issue in the repository this skill ships in.
