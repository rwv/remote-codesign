"""Build the release clients. Run with --update-lock vX.Y.Z to prepare a new release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

LOCK = Path("clients.json")
OUT = Path("dist")


def build(version, update):
    if not re.fullmatch(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version):
        raise ValueError("expected a stable vX.Y.Z release")
    toolchain = Path(".go-version").read_text().strip()
    env = dict(os.environ, CGO_ENABLED="0", GOENV="off", GOWORK="off", GOFLAGS="",
               GOEXPERIMENT="", GOAMD64="v1", GOARM64="v8.0")
    if subprocess.check_output(["go", "env", "GOVERSION"], env=env, text=True).strip() != "go" + toolchain:
        raise ValueError("use Go " + toolchain)
    OUT.mkdir(exist_ok=True)
    sums = {}
    for system in ("darwin", "linux", "windows"):
        for arch in ("amd64", "arm64"):
            name = f"remote-codesign-{system}-{arch}" + (".exe" if system == "windows" else "")
            print("Building", name, flush=True)
            target = OUT / name
            subprocess.run(["go", "build", "-trimpath", "-mod=readonly", "-buildvcs=false",
                            "-ldflags=-s -w -buildid=", "-o", str(target), "./cmd/codesign"],
                           env=dict(env, GOOS=system, GOARCH=arch), check=True)
            sums[name] = hashlib.sha256(target.read_bytes()).hexdigest()
    lock = json.dumps(dict(version=version, sha256=sums), indent=2) + "\n"
    if update:
        LOCK.write_text(lock)
    elif LOCK.read_text() != lock:
        raise ValueError("build differs from clients.json, review the release before publishing")
    hook = "electron-builder.cjs"
    shutil.copyfile(hook, OUT / hook)
    sums[hook] = hashlib.sha256((OUT / hook).read_bytes()).hexdigest()
    (OUT / "SHA256SUMS").write_text("".join(f"{v}  {k}\n" for k, v in sorted(sums.items())))
    if {p.name for p in OUT.iterdir()} != set(sums) | {"SHA256SUMS"}:
        raise ValueError("unexpected release files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--update-lock", action="store_true")
    parser.add_argument("version")
    args = parser.parse_args()
    build(args.version, args.update_lock)
