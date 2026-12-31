"""KhietLabs Extension Review v1.0.0 — Zero-Upload Fleet MV3 Permission Drift & Supply-Chain Auditor.

Compares Period A vs. Period B browser extension inventories across osquery, NinjaOne (ER1.),
and Microsoft Intune Proactive Remediations using the 42-API ER-MV3-1 risk matrix and host-wildcard
containment algebra. Zero network requests, zero third-party runtime dependencies.
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import hashlib
import io
import json
import re
import sys
from pathlib import Path

VERSION = "1.0.0"
PUBLISHER_PUBLIC_HEX = "9b3a28ccb69db56baa301640fd9b691bbdb91ef96e3f58019df3c7dc3d1a0715"

DEFAULT_POLICY: dict = {
    "revision": "ER-MV3-1",
    "bands": {"LOW": 0, "MEDIUM": 20, "HIGH": 45, "CRITICAL": 75},
    "api": {
        "alarms": 2, "storage": 2, "contextMenus": 2, "idle": 2, "notifications": 3,
        "sidePanel": 3, "unlimitedStorage": 4, "activeTab": 6, "offscreen": 6,
        "tabGroups": 6, "identity": 8, "identity.email": 9, "clipboardWrite": 10,
        "bookmarks": 12, "topSites": 12, "tabs": 12, "webNavigation": 14,
        "declarativeNetRequestFeedback": 14, "downloads": 15, "sessions": 15,
        "privacy": 16, "browsingData": 16, "geolocation": 16, "contentSettings": 16,
        "declarativeNetRequest": 18, "declarativeNetRequestWithHostAccess": 18,
        "scripting": 20, "downloads.open": 20, "webRequest": 20, "history": 22,
        "pageCapture": 22, "desktopCapture": 24, "tabCapture": 24, "clipboardRead": 25,
        "userScripts": 26, "management": 28, "webRequestAuthProvider": 28,
        "cookies": 32, "webRequestBlocking": 32, "proxy": 35, "nativeMessaging": 40,
        "debugger": 50,
    },
    "api_cap": 55,
    "host": {"exact": 10, "suffix": 18, "file": 20, "wide": 30},
    "content": {"exact": 8, "suffix": 16, "file": 20, "wide": 24, "extra": 4, "cap": 28},
    "bonus": {"cookies_wide": 20, "script_wide": 15, "request_wide": 15, "downloads_open": 10},
}

BASE = Path(__file__).resolve().parents[1]


def compact(x) -> str:
    return json.dumps(x, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check(ok, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def ver(s: str) -> tuple[int, int, int, int]:
    check(
        isinstance(s, str)
        and re.fullmatch(r"(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){0,3}", s),
        "version",
    )
    a = list(map(int, s.split(".")))
    check(0 < max(a) <= 65535, "version range")
    return tuple(a + [0] * (4 - len(a)))  # type: ignore[return-value]


def host(s: str) -> str:
    if s in ("<all_urls>", "file:///*"):
        return s
    m = re.fullmatch(r"(https?|\*)://(\*|(?:\*\.)?[a-z0-9.-]+)/.*", s, re.I | re.ASCII)
    check(m, f"unsupported host pattern: {s}")
    return m[1].lower() + "://" + m[2].lower() + "/*"  # type: ignore[index]


def kind(s: str) -> str:
    if s == "<all_urls>":
        return "wide"
    if s.startswith("file:"):
        return "file"
    x = host(s).split("/")[2]
    return "wide" if x == "*" else ("suffix" if x.startswith("*.") else "exact")


def parts(s: str) -> set[tuple[str, str]]:
    if s == "<all_urls>":
        return {("all", "*")}
    if s == "file:///*":
        return {("file", "")}
    scheme, _, domain, _ = host(s).split("/")
    return {(sc, domain) for sc in (["http:", "https:"] if scheme == "*:" else [scheme])}


def covered(a: tuple[str, str], b: tuple[str, str]) -> bool:
    (sa, da), (sb, db) = a, b
    return sb == "all" or (
        sa == sb
        and (
            da == db
            or db == "*"
            or (db.startswith("*.") and (da == db[2:] or da.endswith(db[1:])))
        )
    )


def grow(old: list[str], new: list[str]) -> list[str]:
    prev: set[tuple[str, str]] = set().union(*(parts(s) for s in old)) if old else set()
    return sorted(
        s for s in new if any(not any(covered(a, b) for b in prev) for a in parts(s))
    )


def norm(x: dict, policy: dict = DEFAULT_POLICY, strict_unknown_api: bool = True) -> dict:
    check(x.get("mv") == 3 and re.fullmatch(r"[a-p]{32}", str(x.get("id", ""))), "id/mv")
    ver(x["v"])
    out = dict(x)
    for k in ("a", "oa", "h", "oh", "cs"):
        check(isinstance(out.get(k), list), f"missing list dimension: {k}")
    for k in ("a", "oa"):
        out[k] = sorted(set(out[k]))
        if strict_unknown_api:
            check(set(out[k]) <= policy["api"].keys(), f"unrated permission in {out[k]}")
    for k in ("h", "oh"):
        out[k] = sorted(set(map(host, out[k])))
    out["cs"] = sorted(out["cs"], key=compact)
    return out


def score(x: dict, possible: bool = False, policy: dict = DEFAULT_POLICY) -> tuple[int, list[int]]:
    a = set(x["a"]) | (set(x["oa"]) if possible else set())
    h = set(x["h"]) | (set(x["oh"]) if possible else set())
    vals = sorted((policy["api"].get(k, 8) for k in a), reverse=True) + [0, 0]
    A = min(policy["api_cap"], vals[0] + vals[1] // 2)
    H = max((policy["host"][kind(z)] for z in h), default=0)
    C = 0
    for g in x["cs"]:
        if g.get("js"):
            pts = max((policy["content"][kind(z)] for z in g.get("matches", [])), default=0)
            if g.get("all_frames") or g.get("world") == "MAIN":
                pts += policy["content"]["extra"]
            C = max(C, min(policy["content"]["cap"], pts))
    bonuses = [0]
    if H == policy["host"]["wide"]:
        if "cookies" in a:
            bonuses.append(policy["bonus"]["cookies_wide"])
        if a & {"scripting", "userScripts"}:
            bonuses.append(policy["bonus"]["script_wide"])
        if "webRequest" in a or "webRequestBlocking" in a:
            bonuses.append(policy["bonus"]["request_wide"])
    if {"downloads", "downloads.open"} <= a:
        bonuses.append(policy["bonus"]["downloads_open"])
    B = max(bonuses)
    return min(100, A + H + C + B), [A, H, C, B]


def band(n: int, policy: dict = DEFAULT_POLICY) -> str:
    return max((v, k) for k, v in policy["bands"].items() if v <= n)[1]


def parse_snapshot(
    src: str,
    raw: bytes,
    filename: str,
    tenant: str = "default",
    expected_sha: str | None = None,
    expected_iso_time: str | None = None,
    policy: dict = DEFAULT_POLICY,
    strict_unknown_api: bool = True,
) -> tuple[dict, dict, list, str, str]:
    actual_sha = sha(raw)
    if expected_sha is not None:
        check(actual_sha == expected_sha, f"SHA-256 mismatch for {filename}")
    string = raw.decode("utf-8-sig")
    isjson = filename.lower().endswith(".json")
    obj = (
        json.loads(string)
        if isjson
        else list(csv.DictReader(string.splitlines(keepends=True)))
    )
    rows: dict = {}
    scopes: dict = {}
    issues: list = []
    observed_time = expected_iso_time or ""

    def put(s: tuple, x: dict, loc: str) -> None:
        key = s + (x["id"],)
        nx = norm(x, policy=policy, strict_unknown_api=strict_unknown_api)
        if key in rows:
            check(rows[key][0] == nx, "conflicting key")
        else:
            rows[key] = (nx, loc)

    if src == "osquery":
        check(isinstance(obj, dict) and obj.get("action") == "snapshot", "not osquery snapshot")
        unix_ts = float(obj["unixTime"])
        iso_ts = dt.datetime.fromtimestamp(unix_ts, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if expected_iso_time is not None:
            check(unix_ts == dt.datetime.fromisoformat(expected_iso_time).timestamp(), "wrong snapshot timestamp")
        observed_time = expected_iso_time or iso_ts
        for i, r in enumerate(obj["snapshot"]):
            loc = f"/snapshot/{i}"
            if str(r.get("referenced", "1")) == "0":
                issues.append(("UNREFERENCED", obj["hostIdentifier"], loc))
                continue
            check(
                str(r.get("referenced", "1")) == "1"
                and r.get("referenced_identifier", r["identifier"]) == r["identifier"],
                "identity conflict",
            )
            m = json.loads(r["manifest_json"])
            if "manifest_hash" in r and r["manifest_hash"]:
                check(
                    m["version"] == r["version"]
                    and sha(r["manifest_json"].encode()) == r["manifest_hash"],
                    "manifest hash inconsistency",
                )
            s = (
                tenant,
                src,
                obj["hostIdentifier"],
                r["browser_type"],
                str(r["uid"]),
                r["profile_path"].casefold(),
            )
            scopes[s] = True
            put(
                s,
                dict(
                    id=r["identifier"],
                    name=r["name"],
                    v=r["version"],
                    mv=m["manifest_version"],
                    a=m.get("permissions", []),
                    h=m.get("host_permissions", []),
                    oa=m.get("optional_permissions", []),
                    oh=m.get("optional_host_permissions", []),
                    cs=m.get("content_scripts", []),
                    mh=r.get("manifest_hash") or sha(r["manifest_json"].encode()),
                    state=r.get("state") or "?",
                    store=r.get("from_webstore") or "?",
                    update=r.get("update_url", ""),
                ),
                loc,
            )
    elif src in ("ninjaone", "intune"):
        records = obj["results"] if (isjson and isinstance(obj, dict)) else obj
        for i, r in enumerate(records):
            loc = f"/results/{i}" if isjson else f"row {i + 2}"
            if src == "ninjaone":
                dev = str(r["deviceId"] if isjson else r["Device ID"])
                v = r["fields"]["erInventory"]["value"] if isjson else r["ER Inventory"]
                check(isinstance(v, str) and v.startswith("ER1.") and len(v) <= 10000, "NinjaOne ER1 transport")
                z = v[4:]
                d = json.loads(base64.b64decode(z + "=" * (-len(z) % 4), altchars=b"-_", validate=True))
            else:
                dev = str(r["DeviceId"])
                v = r["PreRemediationDetectionScriptOutput"]
                check(
                    not r.get("PreRemediationDetectionScriptError")
                    and len(v.encode("utf-16-le")) <= 4096,
                    "Intune Proactive Remediation output error or >4096 UTF-16LE limit",
                )
                d = json.loads(v)
            check(d.get("er") == 1 and isinstance(d.get("at"), str), "ER1 contract header")
            if expected_iso_time is not None:
                check(d["at"] == expected_iso_time, "clock or contract mismatch")
            if not observed_time:
                observed_time = d["at"]
            if d.get("error"):
                issues.append((d["error"], dev, loc))
                continue
            for j, g in enumerate(d["scopes"]):
                s = (tenant, src, dev, g["browser"], g["user"], g["profile"])
                check(s not in scopes, "repeated scope")
                scopes[s] = g["ok"]
                if not g["ok"]:
                    issues.append(("COLLECTION_FAILED", dev, loc))
                    continue
                for k, x in enumerate(g["items"]):
                    item = dict(x)
                    item.setdefault("mh", "?")
                    item.setdefault("state", "?")
                    item.setdefault("store", "?")
                    put(s, item, loc + f" /scopes/{j}/items/{k}")
    else:
        raise ValueError(f"Unsupported source: {src}")

    return rows, scopes, issues, actual_sha, observed_time


def delta(x: dict | None, y: dict | None) -> tuple[list[str], dict]:
    f: list[str] = []
    d: dict = {}
    if not x:
        return ["NEW_OBSERVED"], d
    if not y:
        return ["NO_LONGER_OBSERVED"], d
    va, vb = ver(x["v"]), ver(y["v"])
    if va != vb:
        f.append("UPGRADE" if va < vb else "ROLLBACK")
    elif x.get("mh") != y.get("mh"):
        f.append("SAME_VERSION_HASH_CHANGED")
    for k, code in [("a", "API"), ("h", "HOST"), ("oa", "OPTIONAL_API"), ("oh", "OPTIONAL_HOST")]:
        for a, b, what in [(x, y, "ADD"), (y, x, "DROP")]:
            vals = grow(a[k], b[k]) if k.endswith("h") else sorted(set(b[k]) - set(a[k]))
            if vals:
                flag = code + "_" + what
                f.append(flag)
                d[flag] = vals
    if x["cs"] != y["cs"]:
        f.append("CONTENT_CHANGED")
        d["CONTENT_CHANGED"] = [x["cs"], y["cs"]]
    if set(x["oa"]) & (set(y["a"]) - set(x["a"])):
        f.append("OPTIONAL_TO_REQUIRED")
    if x.get("update") != y.get("update"):
        f.append("UPDATE_URL_CHANGED")
    if x.get("state") != y.get("state") and "?" not in (x.get("state"), y.get("state")):
        f.append("STATE_CHANGED")
    if x.get("store") != y.get("store"):
        f.append("STORE_CHANGED")
    return f, d


def compare_files(
    src: str,
    path_a: Path,
    path_b: Path,
    tenant: str = "default",
    policy: dict = DEFAULT_POLICY,
    expected_shas: tuple[str | None, str | None] = (None, None),
    expected_times: tuple[str | None, str | None] = (None, None),
    strict_unknown_api: bool = True,
) -> tuple[list[dict], dict]:
    A, SA, ea, sha_a, time_a = parse_snapshot(
        src,
        path_a.read_bytes(),
        path_a.name,
        tenant=tenant,
        expected_sha=expected_shas[0],
        expected_iso_time=expected_times[0],
        policy=policy,
        strict_unknown_api=strict_unknown_api,
    )
    B, SB, eb, sha_b, time_b = parse_snapshot(
        src,
        path_b.read_bytes(),
        path_b.name,
        tenant=tenant,
        expected_sha=expected_shas[1],
        expected_iso_time=expected_times[1],
        policy=policy,
        strict_unknown_api=strict_unknown_api,
    )
    out: list[dict] = []
    times = [time_a, time_b]
    for key in sorted(A.keys() | B.keys()):
        s = key[:-1]
        a, la = A.get(key, (None, ""))
        b, lb = B.get(key, (None, ""))
        if not (SA.get(s) and SB.get(s)):
            f, d = ["SCOPE_GAP"], {}
        else:
            f, d = delta(a, b)
        if not f:
            continue
        n0 = score(a, policy=policy)[0] if a else None
        n1, components = score(b, policy=policy) if b else (None, [])
        future = score(b, True, policy=policy)[0] if b else None
        trigger = bool(
            {
                "NEW_OBSERVED",
                "API_ADD",
                "HOST_ADD",
                "CONTENT_CHANGED",
                "OPTIONAL_TO_REQUIRED",
                "SAME_VERSION_HASH_CHANGED",
                "ROLLBACK",
                "UPDATE_URL_CHANGED",
                "STATE_CHANGED",
                "STORE_CHANGED",
            }
            & set(f)
        )
        lane = (
            "DATA"
            if "SCOPE_GAP" in f
            else "P1"
            if n1 is not None and n1 >= 75 and trigger
            else "P2"
            if trigger or ("OPTIONAL_API_ADD" in f or "OPTIONAL_HOST_ADD" in f) and (future or 0) >= 45
            else "P3"
        )
        t_slug, _, dev, br, user, prof = s
        tid = sha(compact([key, times, policy["revision"], sha_a, sha_b]).encode())

        def ev(item: dict | None) -> dict | None:
            return (
                None
                if not item
                else {k: item.get(k, "?") for k in ("a", "h", "oa", "oh", "cs", "mh", "state", "store")}
            )

        out.append(
            dict(
                ticket="ER-" + tid[:16].upper(),
                tenant=t_slug,
                source=src,
                device=dev,
                browser=br,
                user=user,
                profile=prof.split("\\")[-1],
                profile_ref=sha(compact(s).encode())[:12],
                extension_id=key[-1],
                name=(b or a)["name"],  # type: ignore[index]
                v_a=a["v"] if a else "",
                v_b=b["v"] if b else "",
                events=f,
                detail=d,
                score_a=n0,
                score_b=n1,
                abcs=components,
                band=band(n1, policy=policy) if n1 is not None else "N/A",
                possible=future,
                priority=lane,
                evidence_a=ev(a),
                evidence_b=ev(b),
                file_a=path_a.name,
                file_b=path_b.name,
                loc_a=la,
                loc_b=lb,
                sha_a=sha_a,
                sha_b=sha_b,
                time_a=time_a,
                time_b=time_b,
                policy=policy["revision"],
                grant="UNKNOWN",
                owner="",
                reviewer="",
                decision="NEEDS_DATA" if lane == "DATA" else "PENDING",
                reason="",
                due="",
                expires="",
                external_ref="",
                decided_at="",
            )
        )
    report = dict(
        source=src,
        rows=[len(A), len(B)],
        scopes=[len(SA), len(SB)],
        diagnostics=[ea, eb],
    )
    return out, report


def sort_tickets(rows: list[dict]) -> list[dict]:
    order = ["P1", "P2", "DATA", "P3"]
    return sorted(rows, key=lambda x: (order.index(x["priority"]), x["name"], x["ticket"]))


def run(base_dir: Path | None = None) -> tuple[list[dict], list[dict]]:
    """Run deterministic 6-file multi-source benchmark across samples/."""
    root = base_dir or BASE
    policy = json.loads((root / "collectors" / "mv3-policy.json").read_text(encoding="utf-8"))
    demo_run = json.loads((root / "collectors" / "demo-run.json").read_text(encoding="utf-8"))
    check(demo_run["policy"] == policy["revision"] and demo_run["times"][0] < demo_run["times"][1], "run parameters")
    out: list[dict] = []
    reports: list[dict] = []
    for src in ("osquery", "ninjaone", "intune"):
        pair = sorted(n for n in demo_run["inputs"] if src in n)
        pa = root / "samples" / pair[0]
        pb = root / "samples" / pair[1]
        q, r = compare_files(
            src,
            pa,
            pb,
            tenant=demo_run["tenant"],
            policy=policy,
            expected_shas=(demo_run["inputs"][pair[0]], demo_run["inputs"][pair[1]]),
            expected_times=(demo_run["times"][0], demo_run["times"][1]),
            strict_unknown_api=True,
        )
        out.extend(q)
        reports.append(r)
    return sort_tickets(out), reports


def safe(x) -> str:
    if x is None:
        return ""
    s = compact(x) if isinstance(x, (dict, list)) else str(x)
    s = re.sub("[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069\ufeff]", " ", s)
    return "TEXT " + s if re.match(r"\s*[=+@＝＋＠－-]", s) else s


def export(rows: list[dict], file) -> None:
    if not rows:
        return
    w = csv.writer(file, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow(rows[0].keys())
    w.writerows([safe(v) for v in r.values()] for r in rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="KhietLabs Extension Review v1.0.0 — Offline MV3 Permission Drift & Supply-Chain Auditor"
    )
    ap.add_argument("--demo", action="store_true", help="Run deterministic 3-source SOC/MSP benchmark")
    ap.add_argument("--source", choices=["osquery", "ninjaone", "intune"], help="Telemetry source format")
    ap.add_argument("--period-a", type=Path, help="Baseline Period A file (.json or .csv)")
    ap.add_argument("--period-b", type=Path, help="Current Period B file (.json or .csv)")
    ap.add_argument("--tenant", default="default", help="Tenant / client slug")
    ap.add_argument("--allow-unknown-api", action="store_true", help="Assign default weight to unlisted vendor APIs")
    ap.add_argument("--csv", type=Path, help="Write formula-safe UTF-8-BOM CSV register to file")
    ap.add_argument("--json", type=Path, help="Write JSON audit bundle to file")
    args = ap.parse_args(argv)

    if args.demo or (not args.source and not args.period_a):
        rows, info = run()
    else:
        if not (args.source and args.period_a and args.period_b):
            ap.error("--source, --period-a, and --period-b are required unless --demo is set")
        q, r = compare_files(
            args.source,
            args.period_a,
            args.period_b,
            tenant=args.tenant,
            strict_unknown_api=not args.allow_unknown_api,
        )
        rows, info = sort_tickets(q), [r]

    if args.csv:
        buf = io.StringIO(newline="")
        export(rows, buf)
        args.csv.parent.mkdir(parents=True, exist_ok=True)
        args.csv.write_bytes(buf.getvalue().encode("utf-8-sig"))
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps({"tickets": rows, "reports": info}, ensure_ascii=False, indent=2), encoding="utf-8")

    for row in rows:
        print(f"{row['priority']:4s} | {row['name']:18s} | {str(row['score_a']):>4s} -> {str(row['score_b']):>4s} | {'+'.join(row['events'])}")
    print(compact(info))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
