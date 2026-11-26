#!/usr/bin/env python3
"""Reproduce the corpus run: fetch + scan many actions, one subprocess per repository.

  python3 scripts/bulk_scan.py list.json out.jsonl [--workers 4] [--cache DIR] [--offline]

list.json: [{"action": "owner/repo[/path]", "ref": "v4"}, ...]  (or a text file of
owner/repo[/path]@ref lines). Actions of the same repo@ref share one tarball download from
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
TIMEOUT = 420


def _ipv4_only():
    orig = socket.getaddrinfo

    def gai(host, *a, **k):
        res = orig(host, *a, **k)
        v4 = [r for r in res if r[0] == socket.AF_INET]
        return v4 or res
    socket.getaddrinfo = gai


def _cache_dir(cache, repo, ref):
    return os.path.join(cache, "%s__%s" % (repo.replace("/", "__"), re.sub(r"[^\w.-]", "_", ref)))


def worker(repo, ref, paths, cache, offline):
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
            files = ga.fetch_repo(owner, name, ref)
            if d:
                for rel, text in files.items():
                    p = os.path.join(d, rel)
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    with open(p, "w", encoding="utf-8") as fh:
                        fh.write(text)
                os.makedirs(d, exist_ok=True)
    except Exception as e:
        for p in paths:
            print(json.dumps({"action": repo + ("/" + p if p else ""), "ref": ref, "error": str(e)[:200]}))
        return
    fetched = time.time() - t0
    fs = ga._Files(files)
    for p in paths:
        label = "%s%s@%s" % (repo, "/" + p if p else "", ref)
        try:
            r = ga.scan_action(fs, p, None, label)
        except Exception as e:
            print(json.dumps({"action": repo + ("/" + p if p else ""), "ref": ref, "error": "scan: %s" % str(e)[:200]}))
            continue
        r["action"], r["ref"] = repo + ("/" + p if p else ""), ref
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
