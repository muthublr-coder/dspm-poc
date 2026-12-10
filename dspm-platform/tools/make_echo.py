#!/usr/bin/env python3
"""Print paste-ready echo commands that rebuild every DSPM file on the server.
Run from the project folder on any machine that has the source:  python3 make_echo.py > echo_commands.txt
Each file is gzip-compressed and base64-encoded. Lines over about 1500 characters are split into parts."""
import base64, gzip, pathlib, sys

CHUNK = 1500
root = pathlib.Path(".")
files = sorted(root.glob("dspm/*.py")) + sorted(root.glob("tools/*.py")) + [root / n for n in ("requirements.txt", "deploy.sh", ".env.example", ".gitignore", "README.md")]
for f in files:
    raw = f.read_bytes()
    b64 = base64.b64encode(gzip.compress(raw, 9, mtime=0)).decode()
    dest = "~/dspm-platform/" + f.as_posix()
    parts = [b64[i:i + CHUNK] for i in range(0, len(b64), CHUNK)]
    print(f"\n# {f.as_posix()}  expected final size: {len(raw)} bytes")
    if len(parts) == 1:
        print(f'echo "{b64}" | base64 -d | gunzip > {dest} && wc -c < {dest}')
        continue
    tag = f.stem.replace("_", "")[:6]
    for n, p in enumerate(parts, 1):
        print(f'echo "{p}" > ~/{tag}{n} && wc -c < ~/{tag}{n}   # expect {len(p) + 1}')
    names = " ".join(f"~/{tag}{n}" for n in range(1, len(parts) + 1))
    print(f'cat {names} | tr -d "\\n" | base64 -d | gunzip > {dest} && wc -c < {dest}   # expect {len(raw)}')
