#!/usr/bin/env python3
"""Reproduce the corpus run: fetch + scan many actions, one subprocess per repository.

  python3 scripts/bulk_scan.py list.json out.jsonl [--workers 4] [--cache DIR] [--offline]

list.json: [{"action": "owner/repo[/path]", "ref": "v4"}, ...]  (or a text file of
owner/repo[/path]@ref lines). A path of "*" scans every action.yml in the repository. Actions of the same repo@ref share one tarball download from
codeload.github.com (no API calls). Each repository is scanned in its own subprocess with a
timeout: `re` cannot be interrupted from Python, and one pathological bundle must not stall
the run. --cache keeps the filtered files (action.yml, scripts, bundles) so calibration
re-runs can use --offline instead of downloading again. Resumable: actions already present
in out.jsonl are skipped.
"""
import concurrent.futures as cf
import json
import os
import re
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TIMEOUT = 360


def _ipv4_only():
    orig = socket.getaddrinfo

    def gai(host, *a, **k):
        res = orig(host, *a, **k)
        v4 = [r for r in res if r[0] == socket.AF_INET]
        return v4 or res
    socket.getaddrinfo = gai


def _cache_dir(cache, repo, ref):
    return os.path.join(cache, "%s__%s" % (repo.replace("/", "__"), re.sub(r"[^\w.-]", "_", ref)))


def _tree(repo, ref):
    for a in range(4):
        try:
            r = subprocess.run(["gh", "api", "repos/%s/git/trees/%s?recursive=1" % (repo, ref)],
                               capture_output=True, text=True, timeout=90)
        except subprocess.TimeoutExpired:
            continue
        if r.returncode == 0:
            return json.loads(r.stdout)
        if "Not Found" in r.stdout + r.stderr or "422" in r.stderr:
            return None
        time.sleep(5 * (a + 1))
    return None


def _raw(repo, ref, path):
    import urllib.parse
    import urllib.request
    url = "https://raw.githubusercontent.com/%s/%s/%s" % (repo, urllib.parse.quote(ref, safe=""), urllib.parse.quote(path))
    for a in range(4):
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "gha-audit-bulk"}),
                                          timeout=60).read()
        except Exception as e:
            if getattr(e, "code", 0) == 404:
                return b""
            time.sleep(2 * (a + 1))
    raise IOError("raw fetch failed: " + path)


def fetch_hybrid(ga, repo, ref, paths):
    """Tarball for normal repos; for big ones (binaries, assets, monorepos) only the files the
    scanner keeps, under the requested action dirs, via raw.githubusercontent.com."""
    owner, name = repo.split("/", 1)
    t = _tree(repo, ref)
    if not t or "tree" not in t:
        if "*" in paths:  # may not even be an action repo: do not stream a huge tarball to find out
            raise IOError("tree listing failed")
        return ga.fetch_repo(owner, name, ref)
    blobs = [b for b in t["tree"] if b.get("type") == "blob"]
    if "*" in paths and not any(b["path"].rsplit("/", 1)[-1] in ("action.yml", "action.yaml") for b in blobs):
        return {}  # not an action repository: nothing to download
    if sum(b.get("size", 0) for b in blobs) < 25000000 and not t.get("truncated"):
        return ga.fetch_repo(owner, name, ref)
    dirs = [p for p in paths if p not in ("*",)]
    if "*" in paths:
        dirs = sorted({b["path"].rsplit("/", 1)[0] if "/" in b["path"] else "" for b in blobs
                       if b["path"].rsplit("/", 1)[-1] in ("action.yml", "action.yaml")})[:8]
    want = [b for b in blobs if ga._keep(b["path"], b.get("size", 0))
            and any(not d or b["path"].startswith(d + "/") for d in dirs)]
    # entrypoints declared by each action.yml come first, so a 150-file cap never drops them
    prio = set()
    for b in want:
        if b["path"].rsplit("/", 1)[-1] in ("action.yml", "action.yaml"):
            doc = ga.yaml_load(_raw(repo, ref, b["path"]).decode("utf-8", "replace")) or {}
            runs = doc.get("runs") if isinstance(doc, dict) and isinstance(doc.get("runs"), dict) else {}
            d = b["path"].rsplit("/", 1)[0] if "/" in b["path"] else ""
            prio.add(b["path"])
            for k in ("main", "pre", "post", "image"):
                if runs.get(k):
                    prio.add(ga._join(d, str(runs[k])))
    want.sort(key=lambda b: (b["path"] not in prio, bool(ga.NONRUN_DIR.search(b["path"])), b["path"].count("/"), b["path"]))
    files, total = {}, 0
    for b in want[:150]:
        if total + b.get("size", 0) > ga.MAX_TOTAL:
            continue
        data = _raw(repo, ref, b["path"])
        if b"\x00" in data[:8000]:
            continue
        total += len(data)
        files[b["path"]] = data.decode("utf-8", "replace")
    return files


def worker(repo, ref, paths, cache, offline):
    items = {p: repo + ("/" + p if p else "") for p in paths}
    sys.path.insert(0, ROOT)
    import gha_audit as ga
    _ipv4_only()
    owner, name = repo.split("/", 1)
    d = _cache_dir(cache, repo, ref) if cache else None
    t0 = time.time()
    try:
        if d and os.path.isdir(d):
            files = {}
            for dp, _, fns in os.walk(d):
                for fn in fns:
                    p = os.path.join(dp, fn)
                    files[os.path.relpath(p, d).replace(os.sep, "/")] = open(p, encoding="utf-8", errors="replace").read()
        elif offline:
            raise IOError("not cached")
        else:
            files = fetch_hybrid(ga, repo, ref, paths)
            if d:
                for rel, text in files.items():
                    p = os.path.join(d, rel)
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    with open(p, "w", encoding="utf-8") as fh:
                        fh.write(text)
                os.makedirs(d, exist_ok=True)
    except Exception as e:
        for p in paths:
            print(json.dumps({"action": repo + ("/" + p if p else ""), "item": items[p], "ref": ref, "error": str(e)[:200]}))
        return
    fetched = time.time() - t0
    fs = ga._Files(files)
    if paths == ["*"]:  # every action in the repository (topic-search repos)
        paths = [d for d, _ in ga.find_actions(files)][:8] or [""]
        items = {p: repo + "/*" for p in paths}
    for p in paths:
        label = "%s%s@%s" % (repo, "/" + p if p else "", ref)
        try:
            r = ga.scan_action(fs, p, None, label)
        except Exception as e:
            print(json.dumps({"action": repo + ("/" + p if p else ""), "ref": ref, "error": "scan: %s" % str(e)[:200]}))
            continue
        r["action"], r["item"], r["ref"] = repo + ("/" + p if p else ""), items.get(p, repo), ref
        r["bytes"] = sum(len(t) for t in files.values())
        r["secs"] = round(time.time() - t0, 1)
        r["fetch_secs"] = round(fetched, 1)
        print(json.dumps(r))


def load_list(path):
    if path.endswith(".json"):
        items = json.load(open(path))
        return [(i["action"], i.get("ref") or "HEAD") for i in items]
    out = []
    for ln in open(path):
        ln = ln.strip()
        if ln and not ln.startswith("#"):
            a, _, ref = ln.partition("@")
            out.append((a, ref or "HEAD"))
    return out


def main():
    a = sys.argv[1:]
    if a and a[0] == "--worker":
        repo, ref, paths, cache, offline = a[1], a[2], json.loads(a[3]), a[4] or None, a[5] == "1"
        worker(repo, ref, paths, cache, offline)
        return 0
    workers, cache, offline = 4, None, "--offline" in a
    if "--workers" in a:
        i = a.index("--workers")
        workers = int(a[i + 1])
        del a[i:i + 2]
    if "--cache" in a:
        i = a.index("--cache")
        cache = os.path.abspath(a[i + 1])
        del a[i:i + 2]
    a = [x for x in a if x != "--offline"]
    src, out = a[0], a[1]
    done = set()
    if os.path.exists(out):
        for ln in open(out):
            try:
                d = json.loads(ln)
            except ValueError:
                continue
            if "error" not in d or offline:
                done.add(d["action"].lower())
                done.add(d.get("item", d["action"]).lower())
    groups = {}
    for act, ref in load_list(src):
        if act.lower() in done:
            continue
        parts = act.split("/")
        repo, path = "/".join(parts[:2]), "/".join(parts[2:])
        groups.setdefault((repo, ref), []).append(path)
    print("%d repositories to scan" % len(groups), file=sys.stderr)

    def run(key):
        repo, ref = key
        cmd = [sys.executable, "-I", os.path.abspath(__file__), "--worker", repo, ref, json.dumps(groups[key]),
               cache or "", "1" if offline else "0"]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT)
            lines = [l for l in r.stdout.split("\n") if l.startswith("{")]
            if not lines:
                lines = [json.dumps({"action": repo + ("/" + p if p else ""), "ref": ref,
                                     "error": "worker: %s" % r.stderr.strip()[-200:]}) for p in groups[key]]
            return lines
        except subprocess.TimeoutExpired:
            return [json.dumps({"action": repo + ("/" + p if p else ""), "ref": ref, "error": "timeout"}) for p in groups[key]]

    n = 0
    with open(out, "a") as fh, cf.ThreadPoolExecutor(workers) as ex:
        for lines in ex.map(run, list(groups)):
            for l in lines:
                fh.write(l + "\n")
            fh.flush()
            n += 1
            if n % 50 == 0:
                print("%d/%d" % (n, len(groups)), file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
