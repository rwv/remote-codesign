"""Publish the exact tested files, then advance the compatible Action tags."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

repo = os.environ["GITHUB_REPOSITORY"]
sha = os.environ["GITHUB_SHA"]
tag = os.environ["VERSION"]
dist = Path("dist")


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True).strip()


def api(path, *args):
    return json.loads(gh("api", "repos/" + repo + "/" + path, *args))


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_release(release):
    require(release["tag_name"] == tag and release["target_commitish"] == sha, "release source mismatch")
    require(release["body"].strip() == notes and release["name"] == tag, "unexpected release notes")
    require(not release["prerelease"], "expected a stable release")
    assets = release["assets"]
    require(sorted(a["name"] for a in assets) == sorted(sums), "asset set mismatch")
    for asset in assets:
        require(asset["state"] == "uploaded" and asset["digest"] == "sha256:" + sums[asset["name"]],
                "uploaded asset digest mismatch")


def advance(alias):
    ref = "refs/tags/" + alias
    refs = api("git/matching-refs/tags/" + alias)
    if any(entry["ref"] == ref for entry in refs):
        api("git/" + ref, "-X", "PATCH", "-f", "sha=" + sha, "-F", "force=false")
    else:
        api("git/refs", "-X", "POST", "-f", "ref=" + ref, "-f", "sha=" + sha)
    require(api("git/ref/tags/" + alias)["object"]["sha"] == sha, "alias mismatch")
    print("Verified", alias, sha)


require(os.environ["GITHUB_REF"] == "refs/heads/main", "main only")
require(re.fullmatch(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", tag), "invalid version")
lock = json.loads(Path("clients.json").read_bytes())
require(lock["version"] == tag and len(lock["sha256"]) == 6, "client lock mismatch")
sums = dict(lock["sha256"])
sums["electron-builder.cjs"] = hashlib.sha256(Path("electron-builder.cjs").read_bytes()).hexdigest()
manifest = "".join(f"{v}  {k}\n" for k, v in sorted(sums.items()))
sums["SHA256SUMS"] = hashlib.sha256(manifest.encode()).hexdigest()
require(sorted(p.name for p in dist.iterdir()) == sorted(sums), "unexpected files")
for name, expected in sums.items():
    require(hashlib.sha256((dist / name).read_bytes()).hexdigest() == expected, "file digest mismatch")
require(api("git/ref/heads/main")["object"]["sha"] == sha, "main moved during testing")
major, minor, _ = tag.split(".")
notes = "Initial release." if tag == "v1.0.0" else "Release."
releases = json.loads(gh("api", "--paginate", "--slurp", "repos/" + repo + "/releases?per_page=100"))
current = None
for page in releases:
    for other in page:
        version = other["tag_name"]
        if version == tag:
            current = other
        elif not other["draft"] and re.fullmatch(r"v\d+\.\d+\.\d+", version):
            require(tuple(map(int, tag[1:].split("."))) > tuple(map(int, version[1:].split("."))),
                    "version must increase")
if current is None:
    require(not any(r["ref"] == "refs/tags/" + tag for r in api("git/matching-refs/tags/" + tag)),
            "release tag already exists")
    print(gh("release", "create", tag, "--repo", repo, "--draft", "--target", sha,
             "--title", tag, "--notes", notes, *(str(dist / name) for name in sums)))
    release_id = gh("release", "view", tag, "--repo", repo, "--json", "databaseId", "--jq", ".databaseId")
    current = api("releases/" + release_id)
check_release(current)
if current["draft"]:
    gh("release", "edit", tag, "--repo", repo, "--draft=false", "--latest")
published = api("releases/" + str(current["id"]))
check_release(published)
require(published["immutable"] and not published["draft"], "release is not immutable")
require(api("git/ref/tags/" + tag)["object"]["sha"] == sha, "published tag mismatch")
for attempt in range(8):
    if subprocess.run(["gh", "release", "verify", tag, "--repo", repo]).returncode == 0:
        break
    time.sleep(5)
else:
    raise RuntimeError("could not verify release attestation")
advance(major + "." + minor)
advance(major)
