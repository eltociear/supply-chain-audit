#!/usr/bin/env python3
"""Copy sca.py and the vendored scanners (no tests) into skills/supply-chain-audit/scripts/.

  python3 scripts/sync_skill.py           # run after scripts/sync.py or a change to sca.py
  python3 scripts/sync_skill.py --check   # exit 1 when the copy is out of date
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "skills", "supply-chain-audit", "scripts")


def wanted():
    files = {"sca.py": "sca.py", os.path.join("scanners", "VERSIONS.json"): os.path.join("scanners", "VERSIONS.json")}
    for repo in sorted(os.listdir(os.path.join(ROOT, "scanners"))):
        d = os.path.join(ROOT, "scanners", repo)
        if os.path.isdir(d):
            for f in os.listdir(d):
                if f.endswith(".py") or f == "LICENSE":
                    rel = os.path.join("scanners", repo, f)
                    files[rel] = rel
    return files


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


def main(check):
    files, stale = wanted(), []
    for rel, src in files.items():
        dst, data = os.path.join(OUT, rel), read(os.path.join(ROOT, src))
        if not os.path.isfile(dst) or read(dst) != data:
            stale.append(rel)
            if not check:
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with open(dst, "wb") as fh:
                    fh.write(data)
    for root, _, names in os.walk(OUT):
        for n in names:
            rel = os.path.relpath(os.path.join(root, n), OUT)
            if rel not in files and "__pycache__" not in rel:
                stale.append(rel)
                if not check:
                    os.remove(os.path.join(root, n))
    print("%d file(s) %s" % (len(stale), "out of date" if check else "updated"))
    return 1 if check and stale else 0


if __name__ == "__main__":
    sys.exit(main("--check" in sys.argv))
