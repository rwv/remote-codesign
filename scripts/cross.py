"""Use one disposable loopback signer to exercise the Action on a Unix runner."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time


def exercise(base):
    env = os.environ
    policy = base / "test.toml"
    policy.write_text(f'''service_id = "compatibility"
listen = "127.0.0.1:18766"
state_dir = "state"
formats = ["pe", "msi", "cab"]

[[github]]
repository = "{env['GITHUB_REPOSITORY']}"
repository_id = "{env['REPO_ID']}"
repository_owner_id = "{env['OWNER_ID']}"
environment = "compatibility"
workflow = "release.yml"
allow_dispatch = ["main"]
''')
    executable = base / "lab"
    subprocess.run(["go", "build", "-tags", "lab", "-o", str(executable), "./cmd/codesignd"],
                   env=dict(env, CGO_ENABLED="0"), check=True)
    service = subprocess.Popen([str(executable), "-config", str(policy)], cwd=base)
    try:
        for _ in range(100):
            if service.poll() is not None:
                raise RuntimeError("disposable service stopped")
            try:
                with socket.create_connection(("127.0.0.1", 18766), timeout=1):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("disposable service startup timed out")
        profile = json.loads((base / "state/profile.json").read_bytes())
        profile["routes"].insert(0, dict(name="offline", url="http://127.0.0.1:18767/v1/sign"))
        patterns = "\n".join("payload/**/*." + ext for ext in ("exe", "dll", "cab", "msi"))
        subprocess.run(["node", "action.cjs"], check=True, env=dict(
            env, INPUT_PROFILE=json.dumps(profile), INPUT_MODE="sign", INPUT_FILES=patterns))
        subprocess.run([env["REMOTE_CODESIGN_EXE"], "--check-pe", "payload/hello.exe"], check=True)
        shutil.copyfile(base / "state/test.cer", "payload/test.cer")
    finally:
        service.terminate()
        service.wait(timeout=10)


with tempfile.TemporaryDirectory() as work:
    exercise(Path(work).resolve())
