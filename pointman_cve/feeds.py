"""Where advisories come from. We never keep or edit them: they're fetched when asked for.

- **Recent:** GitHub's advisory database (`api.github.com/advisories`), newest first, reviewed and malware
  advisories across ecosystems, with CVE ids, severities and the versions that fix them. No sign-in needed.
- **Our versions and any one advisory:** OSV.dev (`api.osv.dev`), asked in one batch for every package and
  version our lockfiles pin, and then for each advisory it names. It covers CVE, GHSA, RUSTSEC, PYSEC and
  malicious-package ids, with no hourly limit: GitHub's 60 an hour are kept for the recent list.
- **GitHub Actions** are the exception: OSV keeps their advisories but doesn't compare their versions (asked with
  one, it finds nothing). Each action is asked by name alone, and its pinned tag is checked against each
  advisory's ranges here.
- **Exploitation:** CISA's Known Exploited Vulnerabilities list (CC0, its own feed) and FIRST's EPSS scores (free,
  attribution requested: https://www.first.org/epss), by CVE id, each fetched at most twice a day.
"""

from __future__ import annotations

import functools
import json
import math
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field

from . import cvss

GITHUB = "https://api.github.com/advisories"
OSV = os.environ.get("CVE_OSV_URL") or "https://api.osv.dev/v1"       # CVE_OSV_URL: tests' stand-in OSV
KEV = (os.environ.get("CVE_KEV_URL")                                       # CVE_KEV_URL, CVE_EPSS_URL: tests'
       or "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
EPSS = os.environ.get("CVE_EPSS_URL") or "https://api.first.org/data/v1/epss"
TIMEOUT = 20
SIGNALS_FOR = 12 * 3600  # seconds KEV's list and EPSS scores are reused: both change once a day
SIGNALS_DOWN = 600       # and how long, when they couldn't be had, before they're asked again
EPSS_ASK = 100           # CVEs an EPSS request asks for: its page, and well under its 2,000 characters
CACHE_FOR = 600          # seconds a recent list is reused
BATCH = 500              # OSV's querybatch limit is 1000
# Where Linux distributions keep their CA bundle: Debian, Ubuntu, Arch and NixOS; Fedora and RHEL; openSUSE
CA_BUNDLES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem")

# our ecosystem names (as GitHub's) → OSV's
OSV_ECOSYSTEM = {"rust": "crates.io", "pip": "PyPI", "go": "Go", "npm": "npm", "rubygems": "RubyGems",
                 "maven": "Maven", "nuget": "NuGet", "composer": "Packagist", "swift": "SwiftURL",
                 "actions": "GitHub Actions"}
GITHUB_ECOSYSTEM = {v: k for k, v in OSV_ECOSYSTEM.items()}

Fetch = Callable[[str, bytes | None], object]


def ca_bundle(cafile: str | None, exists: Callable[[str], bool] = os.path.isfile) -> str | None:
    """The CA file HTTPS should use, given OpenSSL's own (`cafile`, None when it has none): the node's Python on NixOS
    looks where NixOS keeps none, and fails every request with CERTIFICATE_VERIFY_FAILED, so it takes the bundle the
    OS keeps. None (OpenSSL's own) when it has one; `SSL_CERT_FILE` counts as its own, OpenSSL reads it."""
    return None if cafile else next((p for p in CA_BUNDLES if exists(p)), None)


@functools.cache
def tls() -> ssl.SSLContext:
    return ssl.create_default_context(cafile=ca_bundle(ssl.get_default_verify_paths().cafile))


def fetch_json(url: str, body: bytes | None = None) -> object:
    """GET (or POST with a JSON body) and the JSON answer; a ValueError saying what went wrong. CVE_OFFLINE=1
    (tests) answers every call that way."""
    if os.environ.get("CVE_OFFLINE") == "1":
        raise ValueError(f"offline: {urllib.parse.urlsplit(url).netloc} not asked")
    req = urllib.request.Request(url, data=body, headers={
        "Accept": "application/json", "User-Agent": "pointman-cve",
        **({"Content-Type": "application/json"} if body is not None else {})})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=tls()) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 403 and "rate limit" in (e.read() or b"").decode("utf-8", "replace").lower():
            raise ValueError("GitHub's advisory database is rate-limited for now (60 an hour without "
                             "sign-in): try again in a while") from None
        raise ValueError(f"{urllib.parse.urlsplit(url).netloc} answered {e.code}") from None
    except (urllib.error.URLError, TimeoutError) as e:
        raise ValueError(f"couldn't reach {urllib.parse.urlsplit(url).netloc}: {e}") from None


@dataclass
class Advisory:
    id: str                               # GHSA, CVE, OSV or MAL id
    aliases: list[str]
    summary: str
    severity: str                         # critical, high, medium, low, unknown
    published: str
    url: str
    kind: str = "reviewed"                # reviewed or malware
    packages: list[dict] = field(default_factory=list)   # {ecosystem, name, vulnerable, fixed}
    score: float | None = None            # its CVSS base score: GitHub's, or OSV's 3.x vector scored
    cvss: str = ""                        # OSV's CVSS vector (3.x, else 4.0)
    kev: bool | None = None               # in CISA's Known Exploited Vulnerabilities list; None: not known
    kev_added: str = ""
    epss: float | None = None             # FIRST's EPSS: the chance it's exploited in the next 30 days, 0 to 1
    withdrawn: str = ""                   # when OSV withdrew it: it isn't a vulnerability after all

    @property
    def cve(self) -> str | None:
        return next((a for a in [self.id, *self.aliases] if a.startswith("CVE-")), None)

    def ids(self) -> list[str]:
        """Its ids, the CVE first when there is one."""
        out = [self.cve] if self.cve else []
        return out + [i for i in [self.id, *self.aliases] if i not in out]


def from_github(a: dict) -> Advisory:
    pkgs = []
    for v in a.get("vulnerabilities") or []:
        p = v.get("package") or {}
        pkgs.append({"ecosystem": p.get("ecosystem") or "", "name": p.get("name") or "",
                     "vulnerable": v.get("vulnerable_version_range") or "",
                     "fixed": v.get("first_patched_version") or ""})
    score, vector = github_score(a)
    return Advisory(id=a.get("ghsa_id") or "", aliases=[a["cve_id"]] if a.get("cve_id") else [],
                    summary=a.get("summary") or "", severity=a.get("severity") or "unknown",
                    published=a.get("published_at") or "", url=a.get("html_url") or "",
                    kind=a.get("type") or "reviewed", packages=pkgs, score=score, cvss=vector)


def github_score(a: dict) -> tuple[float | None, str]:
    """GitHub's CVSS base score and vector: CVSS 3's, else 4.0's (GitHub scores 4.0 itself), else the older `cvss`
    field, which is empty for advisories with only a 4.0 vector. A 0 with no vector is GitHub's "none"."""
    both = a.get("cvss_severities") or {}
    for c in (both.get("cvss_v3"), both.get("cvss_v4"), a.get("cvss")):
        if isinstance(c, dict) and isinstance(c.get("score"), (int, float)) and (c["score"] or c.get("vector_string")):
            return float(c["score"]), str(c.get("vector_string") or "")
    return None, ""


def from_osv(v: dict) -> Advisory:
    pkgs = []
    for aff in v.get("affected") or []:
        p = aff.get("package") or {}
        fixed = [e["fixed"] for r in aff.get("ranges") or [] for e in r.get("events") or [] if "fixed" in e]
        pkgs.append({"ecosystem": GITHUB_ECOSYSTEM.get(p.get("ecosystem"), p.get("ecosystem") or ""),
                     "name": p.get("name") or "", "vulnerable": "", "fixed": ", ".join(fixed),
                     # each version range's events, to place a pinned version in (a git range names commits)
                     "ranges": [list(r.get("events") or []) for r in aff.get("ranges") or []
                                if r.get("type") in ("ECOSYSTEM", "SEMVER")]
                     # git-only: the versions OSV read from its commits (picomatch's "last_affected 4.0.7")
                     or [list(x.get("range") or []) for r in aff.get("ranges") or []
                         for x in (r.get("database_specific") or {}).get("extracted_events") or []],
                     "versions": list(aff.get("versions") or [])})
    vectors = [x for x in (v.get("severity") or []) + [x for aff in v.get("affected") or [] for x in aff.get("severity") or []]
               if isinstance(x, dict) and x.get("score")]
    v3 = next((x["score"] for x in vectors if x.get("type") == "CVSS_V3"), "")
    v4 = next((x["score"] for x in vectors if x.get("type") == "CVSS_V4"), "")
    base = cvss.score(v3) if v3 else None
    sev = ((v.get("database_specific") or {}).get("severity") or "unknown").lower()
    sev = {"moderate": "medium"}.get(sev, sev)
    if sev not in ("critical", "high", "medium", "low"):
        sev = cvss.severity(base)                     # RUSTSEC and PYSEC name none: their vector says
    vid = v.get("id") or ""
    return Advisory(id=vid, aliases=list(v.get("aliases") or []), summary=v.get("summary") or v.get("details", "")[:200],
                    severity=sev, published=v.get("published") or "", url=f"https://osv.dev/vulnerability/{vid}",
                    kind="malware" if vid.startswith("MAL-") else "reviewed", packages=pkgs, score=base,
                    cvss=v3 or v4, withdrawn=v.get("withdrawn") or "")


def merge_aliases(by_advisory: dict[str, list[tuple]], details: dict[str, Advisory | None]) -> dict[str, list[tuple]]:
    """One entry an advisory: OSV names the same one under each database's id (GHSA-…, RUSTSEC-…)."""
    out: dict[str, list[tuple]] = {}
    seen: dict[str, str] = {}
    for aid, keys in by_advisory.items():
        a = details.get(aid)
        names = {aid.upper(), *(i.upper() for i in (a.ids() if a else []))}
        first = next((seen[n] for n in names if n in seen), None)
        if first is None:
            out[aid] = list(keys)
            first = aid
        else:
            out[first] += [k for k in keys if k not in out[first]]
        for n in names:
            seen.setdefault(n, first)
    return out


class Feeds:
    def __init__(self, fetch: Fetch = fetch_json):
        self.fetch = fetch
        self._recent: dict[tuple, tuple[float, list[Advisory]]] = {}
        self._kev: tuple[float, dict[str, str]] | None = None
        self._epss: dict[str, tuple[float, float | None]] = {}
        self._down: tuple[float, str] = (0.0, "")

    def exploited(self, cves: list[str]) -> tuple[dict[str, str] | None, dict[str, float], str]:
        """For these CVE ids: the ones in CISA's KEV list (the day each was added; None when the list couldn't be
        had), their EPSS scores, and why either couldn't be had ("" when both were)."""
        cves = sorted({c.upper() for c in cves if c and c.upper().startswith("CVE-")})
        if not cves:
            return {}, {}, ""
        if time.time() < self._down[0]:
            return None, {}, self._down[1]
        why, kev, scores = [], None, {}
        try:
            listed = self.known_exploited()
            kev = {c: listed[c] for c in cves if c in listed}
        except ValueError as e:
            why.append(f"CISA's KEV list: {e}")
        try:
            scores = self.epss_scores(cves)
        except ValueError as e:
            why.append(f"EPSS: {e}")
        if why:
            self._down = (time.time() + SIGNALS_DOWN, "; ".join(why))
        return kev, scores, "; ".join(why)

    def known_exploited(self) -> dict[str, str]:
        """CISA's Known Exploited Vulnerabilities list: each CVE in it, and the day it was added."""
        if self._kev and time.time() - self._kev[0] < SIGNALS_FOR:
            return self._kev[1]
        got = self.fetch(KEV, None)
        listed = got.get("vulnerabilities") if isinstance(got, dict) else None
        if not isinstance(listed, list):
            raise ValueError("it came back in a shape this doesn't know")
        self._kev = (time.time(), {str(x["cveID"]).upper(): str(x.get("dateAdded") or "")
                                   for x in listed if isinstance(x, dict) and x.get("cveID")})
        return self._kev[1]

    def epss_scores(self, cves: list[str]) -> dict[str, float]:
        """FIRST's EPSS score of each CVE that has one, asked a page at a time."""
        now = time.time()
        ask = [c for c in cves if now - self._epss.get(c, (0.0, None))[0] >= SIGNALS_FOR]
        for i in range(0, len(ask), EPSS_ASK):
            chunk = ask[i:i + EPSS_ASK]
            got = self.fetch(f"{EPSS}?cve={','.join(chunk)}", None)
            rows = got.get("data") if isinstance(got, dict) else None
            if not isinstance(rows, list):
                raise ValueError("it came back in a shape this doesn't know")
            scores = {}
            for row in rows:
                try:
                    scores[str(row["cve"]).upper()] = float(row["epss"])
                except (KeyError, TypeError, ValueError):
                    continue
            for c in chunk:
                self._epss[c] = (now, scores.get(c))
        return {c: e for c in cves if (e := self._epss.get(c, (0.0, None))[1]) is not None}

    def recent(self, ecosystem: str | None = None, days: int = 7, limit: int = 30) -> list[Advisory]:
        """Advisories published in the last `days`, newest first: one ecosystem (GitHub's name), or all."""
        key = (ecosystem, days, limit)
        hit = self._recent.get(key)
        if hit and time.time() - hit[0] < CACHE_FOR:
            return hit[1]
        since = time.strftime("%Y-%m-%d", time.gmtime(time.time() - days * 86400))
        q = {"per_page": str(min(limit, 100)), "sort": "published", "direction": "desc",
             "published": f">={since}"}
        if ecosystem:
            q["ecosystem"] = ecosystem
        got = self.fetch(f"{GITHUB}?{urllib.parse.urlencode(q)}", None)
        out = [from_github(a) for a in got if isinstance(a, dict)] if isinstance(got, list) else []
        self._recent[key] = (time.time(), out)
        return out

    def advisory(self, aid: str) -> Advisory | None:
        """One advisory by any of its ids, from OSV (GHSA and CVE ids too)."""
        aid = aid.strip()
        if aid.upper().startswith(("CVE-", "GHSA-")):
            aid = aid[:5].upper() + aid[5:]
        try:
            got = self.fetch(f"{OSV}/vulns/{urllib.parse.quote(aid)}", None)
            return from_osv(got) if isinstance(got, dict) and got.get("id") else None
        except ValueError as e:
            if "answered 404" in str(e):
                return None
            raise

    def affecting(self, pinned: list[tuple[str, str, str]]) -> dict[tuple[str, str, str], list[str]]:
        """Which of (ecosystem, name, version) have advisories, by OSV id."""
        out = self.actions_affected([k for k in pinned if k[0] == "actions"])
        pinned = [k for k in pinned if k[0] != "actions"]
        for i in range(0, len(pinned), BATCH):
            chunk = pinned[i:i + BATCH]
            body = json.dumps({"queries": [{"package": {"ecosystem": OSV_ECOSYSTEM.get(e, e), "name": n}, "version": v}
                                           for e, n, v in chunk]}).encode()
            got = self.fetch(f"{OSV}/querybatch", body)
            for key, res in zip(chunk, (got or {}).get("results") or [], strict=False):  # type: ignore[union-attr]
                ids = [v["id"] for v in (res or {}).get("vulns") or [] if isinstance(v, dict) and v.get("id")]
                if ids:
                    out[key] = ids
        return out

    def actions_affected(self, pinned: list[tuple[str, str, str]]) -> dict[tuple[str, str, str], list[str]]:
        """affecting() for GitHub Actions: each action's advisories asked by its name alone, in one batch, and the
        pinned tag checked against each one's ranges."""
        names = sorted({n for _, n, _ in pinned})
        ids: dict[str, list[str]] = {}
        for i in range(0, len(names), BATCH):
            chunk = names[i:i + BATCH]
            body = json.dumps({"queries": [{"package": {"ecosystem": OSV_ECOSYSTEM["actions"], "name": n}}
                                           for n in chunk]}).encode()
            got = self.fetch(f"{OSV}/querybatch", body)
            for n, res in zip(chunk, (got or {}).get("results") or [], strict=False):  # type: ignore[union-attr]
                ids[n] = [v["id"] for v in (res or {}).get("vulns") or [] if isinstance(v, dict) and v.get("id")]
        vulns: dict[str, dict] = {}
        out: dict[tuple[str, str, str], list[str]] = {}
        for key in pinned:
            for vid in ids.get(key[1], []):
                if vid not in vulns:
                    got = self.fetch(f"{OSV}/vulns/{urllib.parse.quote(vid)}", None)
                    vulns[vid] = got if isinstance(got, dict) else {}
                if action_affected(vulns[vid], key[1], key[2]):
                    out.setdefault(key, []).append(vid)
        return out


def tag(version: str, missing: float) -> tuple:
    """A version as numbers to compare (v4.1.0 → 4, 1, 0), the parts it leaves out as `missing`."""
    nums: list[float] = []
    for part in version.strip().lstrip("vV").split(".")[:3]:
        m = re.match(r"\d+", part)
        if not m:
            break
        nums.append(int(m.group()))
    return tuple(nums + [missing] * (3 - len(nums)))


def action_affected(vuln: dict, name: str, version: str) -> bool:
    """Whether an action pinned at a tag falls in an OSV advisory's ranges for it. A major tag (v4) moves with its
    releases, so it counts as its newest: only a fix in a later major leaves it affected."""
    v = tag(version, math.inf)
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != OSV_ECOSYSTEM["actions"] or str(pkg.get("name", "")).lower() != name.lower():
            continue
        if any(tag(x, 0) == v for x in aff.get("versions") or []):
            return True
        for r in aff.get("ranges") or []:
            if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            hit = False
            for e in r.get("events") or []:
                if "introduced" in e and v >= tag(e["introduced"], 0):
                    hit = True
                elif "fixed" in e and v >= tag(e["fixed"], 0):
                    hit = False
                elif "last_affected" in e and v > tag(e["last_affected"], 0):
                    hit = False
            if hit:
                return True
    return False
