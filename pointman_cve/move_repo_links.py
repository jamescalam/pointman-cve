"""One-off for a repo that was renamed when a new one took its name, taken out in the next version: the records' links
to its pull requests and commits (`github.com/<from>/pull/<n>`, `/commit/<sha>`) as links to the renamed repo
(`github.com/<to>/…`), since those numbers and hashes now mean another repo's. Only links move: plain text, such as a
confirmation's "pointman-ai/pointman at origin/main (2d12fc4e)", is history and stays as it was written."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

from .impacts import Impact
from .store import READERS, Store

REPO = re.compile(r"^[A-Za-z0-9][\w.-]*/[\w.-]+$")
KINDS = ("pull", "commit")


def patterns(old: str) -> tuple[re.Pattern, re.Pattern]:
    """`link`: a pull request or commit link in `old`, with or without its scheme, ending at the repo's own `/`
    (so `old-private` and `old-infra` never match); `other`: every other link into `old`, or a short `old#12`."""
    o = re.escape(old)
    host = r"(?<![\w.@/-])((?:https?://)?(?:www\.)?github\.com/)"
    link = re.compile(host + o + r"/(pull|commit)/(?=[0-9a-f])", re.IGNORECASE)
    other = re.compile(host + o + r"/(?!(?:pull|commit)/[0-9a-f])[^\s\"',)\]]+|(?<![\w/.-])" + o + r"#\d+",
                       re.IGNORECASE)
    return link, other


def move(store: Store, old: str, new: str, write: bool) -> dict:
    """Counts, and with `write` a new version of each record whose links move. `left`: links into `old` that aren't a
    pull request or commit, still as written; `refused`: records left as they were because the new text doesn't pass
    their check."""
    link, other = patterns(old)

    def one(path: str):
        text = store.get(path) or ""
        kinds = [m[2].lower() for m in link.finditer(text)]
        new_text = link.sub(lambda m: f"{m[1]}{new}/{m[2].lower()}/", text)
        why = ""
        if kinds:
            try:
                Impact.from_toml(new_text).check()
            except (ValueError, TypeError, AttributeError) as e:
                new_text, kinds, why = text, [], str(e)
        if kinds and write:
            store.put(path, new_text)
        return path, kinds, [m[0] for m in other.finditer(new_text)], why

    with ThreadPoolExecutor(max_workers=READERS) as pool:       # each read and written in one go, a few at a time
        done = list(pool.map(one, [f["path"] for f in store.list("impacts/")]))
    return {"records": len(done), "changed": sum(1 for _, kinds, _, _ in done if kinds), "written": write,
            "from": old, "to": new,
            "moved": {k: sum(kinds.count(k) for _, kinds, _, _ in done) for k in KINDS},
            "left": [{"record": path, "links": links} for path, _, links, _ in done if links],
            "refused": [{"record": path, "why": why} for path, _, _, why in done if why]}


def said(got: dict) -> str:
    n = sum(got["moved"].values())
    lines = [f"{got['records']} records: {n} links to {got['from']} in {got['changed']} "
             + (f"moved to {got['to']}" if got["written"] else f"to move to {got['to']} (nothing written: write=true does)")
             + f" ({got['moved']['pull']} pull requests, {got['moved']['commit']} commits)."]
    lines += [f"- Left in {x['record']}: {', '.join(x['links'])}" for x in got["left"]]
    lines += [f"- Not written, {x['record']}: {x['why']}" for x in got["refused"]]
    return "\n".join(lines if got["left"] else [*lines, f"No other link to {got['from']}."])
