#!/usr/bin/env python3
"""Rehearse the private trial twice on a disposable GitHub-hosted machine."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        sys.exit("The rehearsal runs only on a disposable hosted machine")
    sys.path.insert(0, str(HERE))
    import trial
    # Four reads were due after an hour. Two came, and one of those failed.
    lines = [{"time": "2026-01-01T00:00:00Z", "allowed": 200}, {"time": "2026-01-01T00:15:00Z", "allowed": 503}]
    assert trial.score(lines, 1767225600 + 3600) == {"days": 0.04, "reads": 2, "missing": 2, "allowed_percent": 25.0}
    assert trial.score([], 0)["allowed_percent"] is None
    archives = list((ROOT / "engines/keycloak/quarkus/dist/target").glob("*.zip"))
    assert len(archives) == 1
    parts = {"identity-zip": archives[0], "owner-read": os.environ["TRIAL_OWNER_READ"], "worker-recovery": os.environ["TRIAL_WORKER_RECOVERY"],
             "wardveil": os.environ["TRIAL_WARDVEIL"], "client-key": os.environ["TRIAL_CLIENT_KEY"]}

    def tool(*args, installed=True):
        script = trial.HOME / "trial.py" if installed else HERE / "trial.py"
        subprocess.run([sys.executable, "-I", "-B", str(script), *args], check=True, timeout=1500)

    for turn in (1, 2):
        print(f"::group::Trial rehearsal {turn} of 2", flush=True)
        before = trial.surroundings()
        options = [word for name, path in parts.items() for word in ("--" + name, str(path))]
        # A hosted machine is smaller than the VPS, so only the limits differ.
        tool("install", *options, "--min-memory-gb", "1", "--min-disk-gb", "2", installed=False)
        assert trial.surroundings() == before, "install started something"
        tool("start")
        people = (trial.STATE / "people.json").read_text()
        tool("check", *(["--expiry"] if turn == 1 else []))
        tool("stop")
        assert trial.surroundings()["listeners"] == before["listeners"], "stop left a listener"
        tool("start", "--watch")
        assert (trial.STATE / "people.json").read_text() == people, "a restart made new accounts"
        for _ in range(3):
            tool("probe")

        # Restart Docker and every user service, as a machine restart does. Nobody helps.
        parts_before = {name: trial.main_process(name) for name in ("identity", "database", trial.MESH, trial.WARDVEIL)}
        began = time.monotonic()
        subprocess.run(["sudo", "systemctl", "restart", "docker.service", f"user@{os.getuid()}.service"], check=True, timeout=300)
        reader = trial.arrive(trial.READER)
        assert reader.eventually() == "ready"
        reader.leave()
        assert all(trial.main_process(name) not in (0, old) for name, old in parts_before.items()), "a part did not restart"
        assert trial.user_services("is-active", trial.PROBE).strip() == "active", "the regular reads did not come back"
        print(f"PASS everything came back by itself after the system services restarted ({time.monotonic() - began:.0f}s)", flush=True)
        tool("report")

        # A changed program must not start.
        program = trial.BIN / "wardveil"
        original = program.read_bytes()
        program.unlink()
        program.write_bytes(original + b"\0")
        changed = subprocess.run([sys.executable, "-I", "-B", str(trial.HOME / "trial.py"), "start"], capture_output=True, text=True, timeout=300)
        assert changed.returncode and "changed since it was installed" in changed.stderr, changed.stderr
        program.write_bytes(original)
        program.chmod(0o700)

        # The trial must stop itself. Let the outsider in on purpose, then watch.
        if turn == 2:
            trial.user_services("stop", trial.PROBE)  # The regular reads could notice it first.
            callers = trial.load("callers.json")
            callers["readers"].append(json.loads(people)[trial.OUTSIDER])
            trial.private(trial.STATE / "callers.json", json.dumps(callers))
            trial.user_services("restart", trial.WARDVEIL)
            time.sleep(5)
            stopped = subprocess.run([sys.executable, "-I", "-B", str(trial.HOME / "trial.py"), "probe"], capture_output=True, text=True, timeout=300)
            assert stopped.returncode and "a refused person got an answer" in stopped.stderr, (stopped.stdout, stopped.stderr)
            assert trial.surroundings()["listeners"] == before["listeners"], "the trial did not stop"
            again = subprocess.run([sys.executable, "-I", "-B", str(trial.HOME / "trial.py"), "start"], capture_output=True, text=True, timeout=300)
            assert again.returncode and "stopped itself" in again.stderr
            print("PASS the trial stopped itself when a refused person got an answer", flush=True)

        began = time.monotonic()
        subprocess.run([sys.executable, "-I", "-B", str(HERE / "trial.py"), "remove"], check=True, timeout=300)
        assert time.monotonic() - began < 300 and trial.surroundings() == before, "something was left behind"
        print("::endgroup::", flush=True)
        print(f"Private trial rehearsal {turn} of 2: installed, checked, stopped, started again and removed with nothing left behind.", flush=True)


if __name__ == "__main__":
    main()
