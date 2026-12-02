#!/usr/bin/env python3
"""
cwe_tools.py — helper for the cwe-root-cause-mapping skill.

Dependency-free (Python standard library only). Run isolated:

    python3 -I scripts/cwe_tools.py --help

Subcommands
-----------
  version                          Print the live CWE release version (CWE REST API).
  get   <ids>                      Print core fields for one or more CWE weaknesses (comma-separated).
  check <id>                       Report abstraction / mapping usage and whether the entry is a
                                   VALID mapping target under the skill's mandatory rules.
  descend <id> --view <v>          List mappable Base/Variant descendants of <id> within a view —
                                   use to resolve a too-abstract hit to a suggestable weakness.
  nvd   <CVE-ID>                   Pull a CVE from the NVD API (description, CVSS, assigned CWEs, refs).
  osv   <OSV-or-GHSA-ID>           Fetch an advisory from OSV.dev.
  ghsa  <GHSA-ID>                  Fetch a GitHub advisory (includes a cwes[] list).

Options
-------
  --xml <path>   Read CWE data from a local CWE XML file (offline, for get/check/descend) instead of
                 the REST API. Download cwec_latest.xml.zip from
                 https://cwe.mitre.org/data/downloads.html and extract it first.
  --json         Emit raw JSON instead of the human summary.
  --timeout <s>  HTTP timeout in seconds (default 30).

Security posture
----------------
  * Makes ONLY unauthenticated HTTPS GET requests, and ONLY to an allowlisted set of public
    security-data hosts (CWE API, NVD, OSV.dev, GitHub Advisories). See ALLOWED_HOSTS.
  * Never requests, reads, or stores credentials, API keys, tokens, cookies, or secrets, and never
    reads environment variables for them. If rate-limited, it slows down — it does not ask for a key.
  * Touches no files except an explicitly supplied --xml path. It never writes files, never spawns
    subprocesses, and never operates outside the directory you invoke it from.

Mandatory-rule reminder (see references/mapping-rules.md): a valid suggestion is a Weakness of
abstraction Base or Variant whose Mapping Usage is Allowed or Allowed-with-Review. Never a Pillar,
Class, Category, View, Deprecated entry, or a Discouraged/Prohibited one.
"""

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

CWE_API = "https://cwe-api.mitre.org/api/v1"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_API = "https://api.osv.dev"
GH_API = "https://api.github.com"

# Security: the ONLY hosts this tool is permitted to contact. Every request is checked against
# this allowlist and must use HTTPS. This prevents the tool from being pointed at an arbitrary
# endpoint (SSRF / data exfiltration) via a crafted argument or injected reference URL.
ALLOWED_HOSTS = frozenset({
    "cwe-api.mitre.org",        # MITRE CWE REST API
    "services.nvd.nist.gov",    # NVD CVE API
    "api.osv.dev",              # OSV.dev
    "api.github.com",           # GitHub Advisory API
})

VALID_ABSTRACTIONS = {"base", "variant"}
VALID_USAGE = {"allowed", "allowed-with-review"}


# --------------------------------------------------------------------------- http (read-only, GET)
# This tool makes ONLY unauthenticated HTTPS GET requests to the allowlisted public security-data
# hosts above. It never sends request bodies, never reads or transmits credentials/API keys/tokens,
# and accesses no files other than an explicitly provided --xml path.
def _assert_allowed(url):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https":
        raise ValueError(f"Refusing non-HTTPS request: {url!r}")
    if parts.hostname not in ALLOWED_HOSTS:
        raise ValueError(
            f"Refusing request to non-allowlisted host {parts.hostname!r}. "
            f"Allowed hosts: {', '.join(sorted(ALLOWED_HOSTS))}"
        )
    return url


def _get(url, timeout, headers=None):
    _assert_allowed(url)
    safe_headers = {"Accept": "application/json", "User-Agent": "cwe-tools"}
    if headers:
        safe_headers.update(headers)
    # No Authorization/credential headers are ever added.
    safe_headers.pop("Authorization", None)
    req = urllib.request.Request(url, headers=safe_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


# --------------------------------------------------------------------------- field access (tolerant)
def _ci_get(d, *names, default=None):
    """Case-insensitive, multi-spelling lookup in a dict."""
    if not isinstance(d, dict):
        return default
    lower = {k.lower(): v for k, v in d.items()}
    for n in names:
        if n.lower() in lower:
            return lower[n.lower()]
    return default


def _mapping_usage(w):
    notes = _ci_get(w, "MappingNotes", "Mapping_Notes", default={}) or {}
    if isinstance(notes, list):  # some shapes wrap in a list
        notes = notes[0] if notes else {}
    usage = _ci_get(notes, "Usage", default="")
    return (usage or "").strip()


def _suggestions(w):
    notes = _ci_get(w, "MappingNotes", "Mapping_Notes", default={}) or {}
    if isinstance(notes, list):
        notes = notes[0] if notes else {}
    sugg = _ci_get(notes, "Suggestions", "Suggestion", default=[]) or []
    out = []
    if isinstance(sugg, dict):
        sugg = _ci_get(sugg, "Suggestion", default=[]) or [sugg]
    for s in sugg if isinstance(sugg, list) else []:
        cid = _ci_get(s, "CweID", "CWE_ID", "ID")
        name = _ci_get(s, "Name", default="")
        if cid:
            out.append(f"CWE-{cid} {name}".strip())
    return out


def _summ(w):
    return {
        "id": _ci_get(w, "ID", "CweID"),
        "name": _ci_get(w, "Name", default=""),
        "abstraction": _ci_get(w, "Abstraction", default=""),
        "structure": _ci_get(w, "Structure", default=""),
        "usage": _mapping_usage(w),
        "suggestions": _suggestions(w),
        "description": (_ci_get(w, "Description", default="") or "")[:400],
    }


def _verdict(s):
    name = (s.get("name") or "").strip().upper()
    ab = (s.get("abstraction") or "").lower()
    us = (s.get("usage") or "").lower()
    if name.startswith(("DEPRECATED:", "OBSOLETE:")):
        return "INVALID — deprecated/obsolete entry; never suggest."
    if ab == "pillar":
        return "INVALID — Pillar is too abstract; resolve to a Base/Variant descendant."
    if ab in ("category", "view"):
        return f"INVALID — {ab.capitalize()} is not a weakness; never a mapping target."
    if ab == "class":
        return ("AVOID — Class; use a Base/Variant descendant. Class is a last-resort fallback "
                "only (see mapping-rules.md) and only if its own Usage is Allowed.")
    if us == "prohibited":
        return "INVALID — Mapping Usage Prohibited (likely a Category/View/Deprecated); never suggest."
    if us == "discouraged":
        return "INVALID — Mapping Usage Discouraged; use a better descendant (see suggestions)."
    if ab in VALID_ABSTRACTIONS and us in VALID_USAGE:
        return "VALID — suggestable (Base/Variant and Mapping Allowed)."
    if ab in VALID_ABSTRACTIONS and not us:
        return "LIKELY VALID — Base/Variant, but Mapping Usage not found; confirm it is Allowed."
    return f"REVIEW — abstraction='{s.get('abstraction')}', usage='{s.get('usage')}'; verify against rules."


# --------------------------------------------------------------------------- XML (offline)
def _load_xml(path):
    import xml.etree.ElementTree as ET

    tree = ET.parse(path)
    root = tree.getroot()
    idx = {}

    def local(tag):
        return tag.rsplit("}", 1)[-1]

    for el in root.iter():
        if local(el.tag) in ("Weakness", "Category", "View"):
            wid = el.get("ID")
            if not wid:
                continue
            entry = {
                "ID": wid,
                "Name": el.get("Name", ""),
                "Abstraction": el.get("Abstraction", "Category" if local(el.tag) == "Category" else ("View" if local(el.tag) == "View" else "")),
                "Structure": el.get("Structure", ""),
                "_type": local(el.tag),
            }
            for child in el.iter():
                lt = local(child.tag)
                if lt == "Description" and child.text:
                    entry.setdefault("Description", "".join(child.itertext()).strip())
                if lt == "Mapping_Notes":
                    usage_el = child.find("{*}Usage")
                    entry["MappingNotes"] = {"Usage": (usage_el.text or "").strip() if usage_el is not None else ""}
            idx[wid] = entry
    return idx


# --------------------------------------------------------------------------- commands
def cmd_version(args):
    data = _get(f"{CWE_API}/cwe/version", args.timeout)
    print(json.dumps(data, indent=2) if args.json else f"CWE version: {_ci_get(data,'ContentVersion','Version', default=data)}")


def _fetch_weaknesses(ids, args):
    if args.xml:
        idx = _load_xml(args.xml)
        return [idx[i] for i in ids if i in idx]
    data = _get(f"{CWE_API}/cwe/weakness/{','.join(ids)}", args.timeout)
    return _ci_get(data, "Weaknesses", default=data if isinstance(data, list) else []) or []


def _without_status(value):
    """Remove unreliable Status metadata from JSON output without interpreting it."""
    if isinstance(value, dict):
        return {k: _without_status(v) for k, v in value.items() if str(k).lower() != "status"}
    if isinstance(value, list):
        return [_without_status(v) for v in value]
    return value


def cmd_get(args):
    ids = [i.strip() for i in args.ids.split(",") if i.strip()]
    ws = _fetch_weaknesses(ids, args)
    if args.json:
        print(json.dumps(_without_status(ws), indent=2))
        return
    for w in ws:
        s = _summ(w)
        print(f"CWE-{s['id']}  {s['name']}")
        print(f"  Abstraction: {s['abstraction'] or '?'}   Structure: {s['structure'] or '?'}")
        print(f"  Mapping Usage: {s['usage'] or '(not found)'}")
        if s["suggestions"]:
            print(f"  Suggestions:  {', '.join(s['suggestions'])}")
        if s["description"]:
            print(f"  {s['description']}")
        print()


def cmd_check(args):
    ws = _fetch_weaknesses([args.id.strip()], args)
    if not ws:
        print(f"CWE-{args.id}: not found (may be a Category/View, or wrong id).")
        sys.exit(2)
    s = _summ(ws[0])
    v = _verdict(s)
    if args.json:
        print(json.dumps({**s, "verdict": v}, indent=2))
        return
    print(f"CWE-{s['id']}  {s['name']}")
    print(f"  Abstraction: {s['abstraction'] or '?'}   Mapping Usage: {s['usage'] or '(not found)'}")
    print(f"  Verdict: {v}")
    if s["suggestions"]:
        print(f"  Better entries (from Mapping Notes): {', '.join(s['suggestions'])}")


def cmd_descend(args):
    if args.xml:
        print("descend requires the REST API (relationship traversal); omit --xml.", file=sys.stderr)
        sys.exit(2)
    url = f"{CWE_API}/cwe/{args.id.strip()}/descendants"
    if args.view:
        url += "?" + urllib.parse.urlencode({"view": args.view})
    data = _get(url, args.timeout)
    # Normalize: data may be a list of ids, or of objects.
    items = data if isinstance(data, list) else _ci_get(data, "Weaknesses", default=[]) or []
    # Resolve ids to full weaknesses if needed.
    if items and not isinstance(items[0], dict):
        ids = [str(i) for i in items]
        items = _fetch_weaknesses(ids, args)
    rows = []
    for w in items:
        s = _summ(w)
        if (s["abstraction"] or "").lower() in VALID_ABSTRACTIONS and (s["usage"] or "").lower() in VALID_USAGE:
            rows.append(s)
    if args.json:
        print(json.dumps(rows, indent=2))
        return
    print(f"Mappable Base/Variant descendants of CWE-{args.id} "
          f"{'in view ' + args.view if args.view else '(all views)'}: {len(rows)} found\n")
    for s in rows:
        print(f"  CWE-{s['id']:<6} [{s['abstraction']:<7}] {s['name']}  (Usage: {s['usage']})")
    if not rows:
        print("  none — widen the view/stage or inspect children manually.")


def cmd_nvd(args):
    url = f"{NVD_API}?" + urllib.parse.urlencode({"cveId": args.cve.strip()})
    data = _get(url, args.timeout)
    if args.json:
        print(json.dumps(data, indent=2))
        return
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        print(f"{args.cve}: no record in NVD.")
        return
    cve = vulns[0].get("cve", {})
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", []) if d.get("value")})
    vectors = []
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in cve.get("metrics", {}).get(key, []):
            v = m.get("cvssData", {}).get("vectorString")
            if v:
                vectors.append(v)
    print(f"{args.cve}")
    print(f"  Description: {desc[:500]}")
    print(f"  NVD-assigned CWE(s): {', '.join(cwes) or '(none)'}   <-- hint only; re-verify against the rules")
    if vectors:
        print(f"  CVSS: {vectors[0]}")
    print("  References:")
    for r in cve.get("references", [])[:8]:
        print(f"    - {r.get('url')}")


def cmd_osv(args):
    data = _get(f"{OSV_API}/v1/vulns/{args.id.strip()}", args.timeout)
    if args.json:
        print(json.dumps(data, indent=2))
        return
    print(f"{data.get('id')}  aliases: {', '.join(data.get('aliases', [])) or '(none)'}")
    print(f"  Summary: {data.get('summary','')}")
    affected = {a.get("package", {}).get("name") for a in data.get("affected", []) if a.get("package")}
    if affected:
        print(f"  Affected packages: {', '.join(sorted(filter(None, affected)))}")
    print("  References:")
    for r in data.get("references", [])[:8]:
        print(f"    - {r.get('url')}")


def cmd_ghsa(args):
    data = _get(f"{GH_API}/advisories/{args.id.strip()}", args.timeout,
                headers={"Accept": "application/vnd.github+json", "User-Agent": "cwe-tools"})
    if args.json:
        print(json.dumps(data, indent=2))
        return
    cwes = [c.get("cwe_id") for c in data.get("cwes", [])]
    print(f"{data.get('ghsa_id')}  ({', '.join(i.get('value','') for i in data.get('identifiers', []))})")
    print(f"  Summary: {data.get('summary','')}")
    print(f"  Advisory CWE(s): {', '.join(filter(None, cwes)) or '(none)'}   <-- hint only; re-verify")
    print("  References:")
    for r in data.get("references", [])[:8]:
        if isinstance(r, str):
            ref_url = r
        elif isinstance(r, dict):
            ref_url = r.get("url")
        else:
            ref_url = None
        if ref_url:
            print(f"    - {ref_url}")


def main():
    p = argparse.ArgumentParser(description="CWE root-cause mapping helper (stdlib only).")
    p.add_argument("--json", action="store_true", help="emit raw JSON")
    p.add_argument("--timeout", type=float, default=30.0, help="HTTP timeout seconds")
    p.add_argument("--xml", help="local CWE XML file for offline get/check")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("version").set_defaults(func=cmd_version)
    g = sub.add_parser("get"); g.add_argument("ids"); g.set_defaults(func=cmd_get)
    c = sub.add_parser("check"); c.add_argument("id"); c.set_defaults(func=cmd_check)
    d = sub.add_parser("descend"); d.add_argument("id"); d.add_argument("--view"); d.set_defaults(func=cmd_descend)
    n = sub.add_parser("nvd"); n.add_argument("cve"); n.set_defaults(func=cmd_nvd)
    o = sub.add_parser("osv"); o.add_argument("id"); o.set_defaults(func=cmd_osv)
    h = sub.add_parser("ghsa"); h.add_argument("id"); h.set_defaults(func=cmd_ghsa)

    args = p.parse_args()
    try:
        args.func(args)
    except urllib.error.HTTPError as e:
        print(f"HTTP {e.code} for request: {e.reason}", file=sys.stderr)
        sys.exit(1)
    except urllib.error.URLError as e:
        print(f"Network error: {e.reason}. If offline, use --xml for CWE data; enrichment needs network.",
              file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
