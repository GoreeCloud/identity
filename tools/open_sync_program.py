"""Open Sync's real gateway program, launcher, operator commands and a disposable
PostgreSQL against real engine tokens. Used only by open_sync_fixture.py.
Never reaches a live realm, ledger, database or person.
"""
import base64
import contextlib
import hashlib
import html
import http.client
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time

from open_sync_consent import CLEANER, CONSENT, ORIGIN, PURPOSE, WITHDRAWALS

INSTANCE = "fixture-home"
SETTINGS = {"app": "browser", "profile": "default", "name": "settings"}
FENCE, GATEWAY, OPERATOR = "open-sync-fence", "open-sync-gateway", "open-sync-operator"
EXCHANGE = "exchange"  # Open Sync's sealing library, for tests.
MANAGE = "opensync.devices.manage"
SIGNED_IN = ("approve-device", "remove-device", "release")
SIGN_IN_PORT = 18773  # The app's registered return address in open_sync_fixture.py.


class LocalHttp(http.client.HTTPConnection):
    """HTTP over the program's private socket."""

    def __init__(self, path):
        super().__init__("localhost", timeout=20)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Lock:
    """What an app on one device does with a person's sync code, through Open Sync's own library."""

    def __init__(self, program, code=None):
        self.program = program
        self.code = code or self.run(ask="code")
        self.keys = self.run(ask="keys", code=self.code, app=SETTINGS["app"])

    def run(self, **ask):
        done = subprocess.run([self.program], input=json.dumps(ask) + "\n", capture_output=True, text=True,
                              check=True, timeout=20, env={})
        return json.loads(done.stdout)

    def at(self, record, revision):
        return {"keys": self.keys, "app": SETTINGS["app"], "profile": SETTINGS["profile"],
                "collection": SETTINGS["name"], "record": record, "revision": revision, "schema": 1}

    def seal(self, record, revision, content):
        return bytes.fromhex(self.run(ask="seal", content=content.hex(), **self.at(record, revision))["value"])

    def open(self, change):
        """The content, or None if it is not locked for exactly this place with this code."""
        value = base64.b64decode(change["op"]["put"]).hex()
        found = self.run(ask="open", value=value, **self.at(change["record"], change["revision"]))
        return bytes.fromhex(found["current"]) if "current" in found else None


@contextlib.contextmanager
def disposable_database(checkout):
    """Open Sync's own network-less test database: its socket, and a way to read all that it
    keeps. It removes itself when this ends."""
    script = 'set -euo pipefail; . "$1"; echo "ready $socket $cid"; read -r _ || true'
    child = subprocess.Popen(["bash", "-c", script, "bash", str(checkout / "adapters/postgres/disposable.sh")],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        # The image prints progress lines first on some versions, so look for ours.
        for line in child.stdout:
            if line.startswith("ready "):
                _, place, container = line.split()
                yield place, lambda: subprocess.run(
                    ["docker", "exec", container, "pg_dump", "-U", "postgres", "--data-only", "--schema=open_sync",
                     "opensync_fixture"], check=True, capture_output=True, text=True, timeout=40).stdout
                break
        else:
            raise AssertionError("Open Sync's disposable database did not start")
    finally:
        child.stdin.close()
        child.stdout.read()
        child.wait(timeout=60)


def check_program(checkout, programs, issuer, cert, keys, sign_in, subjects, center, browse, sessions, revoke, say):
    checkout, storage = Path(checkout), Path(checkout) / "storage/sqlite"
    with tempfile.TemporaryDirectory(prefix="osp-") as folder, disposable_database(checkout) as (database, stored):
        root = Path(folder)
        for name in ("ledger", "witness", "run", "bin"):
            (root / name).mkdir(mode=0o700)
        for name in (FENCE, GATEWAY, OPERATOR):
            # The launcher refuses programs that others could replace.
            subprocess.run(["install", "-m", "700", str(Path(programs) / name), str(root / "bin" / name)], check=True)
        endpoint, config = root / "run/gateway.sock", root / "gateway.json"
        ledger, witness = root / "ledger/l.sqlite", root / "witness/w.sqlite"
        subprocess.run([sys.executable, "-B", "-c", "import sys; from recovery_witness import WitnessedAuthority as W; "
                        "W.provision(*sys.argv[1:4], []).close()", str(ledger), str(witness), INSTANCE],
                       cwd=storage, check=True, timeout=20)
        options = ["--ledger", str(ledger), "--witness", str(witness), "--instance", INSTANCE,
                   "--fence-program", str(root / "bin" / FENCE), "--socket", database,
                   "--database", "opensync_fixture", "--login", "open_sync_recoverer"]
        launchers = []
        operators = root / "operators.json"
        operators.write_text(json.dumps({
            "issuer": issuer, "audience": "opensync-api", "scope": MANAGE, "clients": ["sync-admin"],
            "operators": [subjects["alex"]], "sign_in": {"client": "sync-admin", "port": SIGN_IN_PORT}, "key_file": str(keys / "opensync.key"), "roots_file": str(cert)}))
        operators.chmod(0o600)

        def operator_token(name):
            return sign_in(name, "openid " + MANAGE, client="sync-admin")

        def configure(key):
            config.write_text(json.dumps({
                "instance": INSTANCE, "listen": str(endpoint),
                "postgres": {"socket": database, "port": 5432, "database": "opensync_fixture",
                             "login": "open_sync_native", "deadline_seconds": 5},
                "identity": {"issuer": issuer, "audience": "opensync-api", "read_scope": "opensync.state.read",
                             "write_scope": "opensync.state.write", "clients": ["sync-app"],
                             "key_file": str(key), "roots_file": str(cert)},
                "consent": {"address": ORIGIN, "audience": "shield-api", "scope": CONSENT, "roots_file": str(cert),
                            "purposes": {SETTINGS["app"]: PURPOSE}},
                "withdrawals": {"client": CLEANER, "scope": WITHDRAWALS, "key_file": str(keys / (CLEANER + ".key"))},
                # No app may leave content here that it did not lock.
                "locked_by_app": []}))
            config.chmod(0o600)

        def operator(command, expected, *more, token=None, code=0):
            """Alex is the operator, and signs in for each change."""
            if command in SIGNED_IN:
                token = token or operator_token("alex")
                more = ("--operator-program", str(root / "bin" / OPERATOR), "--operator-config", str(operators),
                        "--operator-token-stdin", *more)
            done = subprocess.run([sys.executable, "-B", str(storage / "recovery_supervisor.py"), command, *options, *more],
                                  input=token or "", capture_output=True, text=True, timeout=40)
            assert not token or token not in done.stdout + done.stderr
            answer = json.loads(done.stdout)
            if answer.get("state") == "not-signed-in" != expected:
                # The program itself says why, in a word without personal details.
                asked = subprocess.run([root / "bin" / OPERATOR, "--config", operators], input=token or "",
                                       capture_output=True, text=True, timeout=40, env={})
                done.stderr += f"asked again: {asked.returncode} {asked.stderr}"
            assert (done.returncode, answer.get("state")) == (code, expected), (command, answer, done.stderr)
            return answer

        def operator_with_browser(name, words, command, *more):
            """The way a person does it: open the link, press the button, sign in at Identity."""
            before = sessions(name, "sync-admin")
            child = subprocess.Popen(
                [sys.executable, "-B", str(storage / "recovery_supervisor.py"), command, *options, "--operator-program",
                 str(root / "bin" / OPERATOR), "--operator-config", str(operators), *more],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            here = f"http://127.0.0.1:{SIGN_IN_PORT}"

            def page(address):
                assert address.startswith(here + "/")
                with contextlib.closing(http.client.HTTPConnection("127.0.0.1", SIGN_IN_PORT, timeout=20)) as link:
                    link.request("GET", address.removeprefix(here))
                    answer = link.getresponse()
                    return answer.status, answer.read().decode()

            try:
                link = next((line.strip() for line in child.stderr if here in line), None)
                assert link, "Open Sync showed no link"
                status, shown = page(link)
                button = re.findall(r'<a class="main" href="([^"]+)"', shown)
                assert status == 200 and words in shown and len(button) == 1
                back = browse(html.unescape(button[0]), name)
                status, shown = page(back)
                out, err = child.communicate(timeout=30)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate()
            assert "eyJ" not in out + err + shown, "A token was shown"
            assert sessions(name, "sync-admin") == before, "The operator's session is still open at Identity"
            return status, child.returncode, json.loads(out)

        def serve():
            child = subprocess.Popen([sys.executable, "-B", str(storage / "gateway_launcher.py"), *options, "--gateway-program",
                                      str(root / "bin" / GATEWAY), "--config", str(config), "--interval", "1"],
                                     stdout=subprocess.PIPE, text=True)
            launchers.append(child)
            said = json.loads(child.stdout.readline() or "null")
            assert said and said["state"] == "serving", said
            return child, said["authority_epoch"]

        locks = {person: Lock(Path(programs) / EXCHANGE) for person in ("alex", "blair")}

        class Device:
            def __init__(self, person, name, token):
                self.person, self.name, self.token, self.secret = person, name, token, secrets.token_hex(32)
                # The person types the same code on each of their devices.
                self.lock = Lock(Path(programs) / EXCHANGE, locks[person].code)

            def content(self, record):
                return f"https://example.invalid/{self.person}/{record}".encode()

            def details(self):
                return ("--subject", subjects[self.person], "--account", self.person, "--device", self.name,
                        "--digest", hashlib.sha256(bytes.fromhex(self.secret)).hexdigest(),
                        "--collection", "/".join(SETTINGS.values()))

            def approve(self):
                operator("approve-device", "approved", *self.details())

            def ask(self, ask, **change):
                request = {"token": self.token, "device": self.name, "secret": self.secret, "ask": ask, **change}
                with contextlib.closing(LocalHttp(endpoint)) as link:
                    link.request("POST", "/v1", json.dumps(request), {"Content-Type": "application/json"})
                    answer = link.getresponse()
                    assert answer.status == 200, answer.status
                    return json.loads(answer.read())

            def read(self):
                """Everything from the beginning, confirmed as stored."""
                begun = self.ask({"begin": {"collection": SETTINGS}})
                if begun != {"ok": {}}:
                    return begun
                found = self.ask({"pull": {"collection": SETTINGS, "limit": 100}})
                if "ok" not in found:
                    return found
                assert not found["ok"]["more"]
                assert self.ask({"acknowledge": {"collection": SETTINGS, "at": found["ok"]["next"]}}) == {"ok": {}}
                changes = found["ok"]["changes"]
                for change in changes:
                    assert self.lock.open(change) == self.content(change["record"]), change["record"]
                return [change["record"] for change in changes]

            def write(self, record, epoch, body=None):
                body = body or self.lock.seal(record, 1, self.content(record))
                return self.ask({"push": {"collection": SETTINGS, "epoch": epoch, "changes": [
                    {"id": record, "record": record, "base": 0, "schema": 1,
                     "op": {"put": base64.b64encode(body).decode()}}]}})

        try:
            configure(keys / "opensync.key")
            phone, laptop = (Device("alex", name, sign_in("alex")) for name in ("phone", "laptop"))
            blair = Device("blair", "phone", sign_in("blair"))
            phone.approve()
            blair.approve()
            child, epoch = serve()
            # GoreeShield is not running yet, so nobody can say what Alex agreed to.
            assert phone.read() == {"error": "consent_unavailable"} and phone.ask("epoch") == {"ok": {"epoch": epoch}}
            center.__enter__()
            assert phone.read() == [] and "ok" in phone.write("from-phone", epoch)
            assert blair.read() == [] and "ok" in blair.write("from-blair", epoch)
            assert laptop.read() == {"error": "unauthenticated"}
            status, code, answer = operator_with_browser("blair", "Let laptop sync?", "approve-device", *laptop.details())
            assert (status, code, answer) == (403, 3, {"state": "not-signed-in"})
            assert laptop.read() == {"error": "unauthenticated"}
            status, code, answer = operator_with_browser("alex", "Let laptop sync?", "approve-device", *laptop.details())
            assert (status, code, answer["state"]) == (200, 0, "approved"), answer
            say("the operator approves a device by signing in with a browser; no token is shown, "
                "the session at Identity ends, and another person is refused.")
            until = time.monotonic() + 20
            while laptop.read() != ["from-phone"]:
                assert time.monotonic() < until, laptop.read()
                time.sleep(.5)
            assert "ok" in laptop.write("from-laptop", epoch)
            assert phone.read() == ["from-phone", "from-laptop"] and blair.read() == ["from-blair"]
            assert child.poll() is None
            say("the whole program syncs one person's devices, and one command adds a device while it runs.")

            # Content that an app forgot to lock is refused, and the server cannot read the rest.
            assert phone.write("forgotten", epoch, phone.content("forgotten")) == {"error": "not_locked"}
            assert phone.read() == ["from-phone", "from-laptop"]
            kept = stored()
            assert b"GCSYNC".hex() in kept
            for secret in (b"example.invalid", phone.lock.code.encode(), phone.lock.code.replace("-", "").encode()):
                assert secret.decode() not in kept and secret.hex() not in kept, "The server kept something readable"
            pulled = phone.ask({"pull": {"collection": SETTINGS, "limit": 100}})["ok"]["changes"]
            assert len(pulled) == 2 and [blair.lock.open(change) for change in pulled] == [None, None]
            say("the server refuses content that is not locked and keeps nothing readable, "
                "and one person's sync code opens nothing of another's.")

            center.decide("alex", False)
            for device in (phone, laptop):
                assert device.read() == {"error": "consent_required"}
                assert device.write("must-not-appear", epoch) == {"error": "consent_required"}
            assert blair.read() == ["from-blair"]
            center.__exit__()
            assert blair.read() == {"error": "consent_unavailable"}
            center.__enter__()
            center.decide("alex", True)
            assert phone.read() == ["from-phone", "from-laptop"] and laptop.read() == ["from-phone", "from-laptop"]
            assert child.poll() is None
            say("the whole program stops for one person who withdraws, and for everyone while GoreeShield is down.")

            for stolen in ({"token": blair.token}, {"secret": blair.secret}, {"token": sign_in("alex", "openid")}):
                assert phone.ask("epoch", **stolen) == {"error": "unauthenticated"}, sorted(stolen)
            reader = Device("alex", "phone", sign_in("alex", "openid opensync.state.read"))
            reader.secret = phone.secret
            assert reader.read() == ["from-phone", "from-laptop"]
            assert reader.write("must-not-appear", epoch) == {"error": "insufficient_scope"}
            revoke(phone.token)
            assert phone.ask("epoch") == {"error": "unauthenticated"}
            phone.token = sign_in("alex")
            assert phone.ask("epoch") == {"ok": {"epoch": epoch}}
            say("the whole program refuses a mixed-up person, device or scope, and a revoked sign-in at once.")

            # Being signed in is not enough, and neither is being the operator.
            ended = operator_token("alex")
            revoke(ended, "sync-admin")
            for token in (operator_token("blair"), sign_in("alex"), ended):
                operator("remove-device", "not-signed-in", "--account", "alex", "--device", "laptop", token=token, code=3)
                operator("release", "not-signed-in", token=token, code=3)
            assert laptop.read() == ["from-phone", "from-laptop"]
            assert phone.ask("epoch", token=operator_token("alex")) == {"error": "unauthenticated"}
            say("only the named operator, signed in through the operators' app, can change the approved devices.")

            operator("remove-device", "closed", "--account", "alex", "--device", "laptop")
            last, _ = child.communicate(timeout=20)
            assert (json.loads(last.splitlines()[-1])["state"], child.returncode) == ("superseded", 1)
            child, epoch = serve()
            # The laptop's owner is still signed in.
            assert laptop.read() == {"error": "unauthenticated"}
            assert phone.read() == ["from-phone", "from-laptop"] and "ok" in phone.write("later", epoch)
            operator("lock-out", "locked-out")
            assert child.wait(timeout=20) == 1
            blocked = subprocess.run([sys.executable, "-B", str(storage / "gateway_launcher.py"), *options, "--gateway-program",
                                      str(root / "bin" / GATEWAY), "--config", str(config)],
                                     capture_output=True, text=True, timeout=60)
            assert (blocked.returncode, json.loads(blocked.stdout)["state"]) == (1, "locked-out")
            operator("release", "closed")
            history = operator("devices", None)["history"]
            assert {h["operator"] for h in history if h["action"] in ("approve", "remove", "release")} == {subjects["alex"]}
            say("a lock-out survives a restart until the operator ends it, and the ledger names the operator.")

            # Alex withdraws, and then deletes what is still there.
            child, epoch = serve()
            forget = {"forget": {"app": SETTINGS["app"]}}
            assert phone.read() == ["from-phone", "from-laptop", "later"]
            center.decide("alex", False)
            assert phone.read() == {"error": "consent_required"}
            for person, error in ((blair.token, "unauthenticated"), (reader.token, "insufficient_scope")):
                assert phone.ask(forget, token=person) == {"error": error}
            assert phone.ask(forget) == {"ok": {}}
            center.decide("alex", True)
            assert phone.write("from-phone", epoch) == {"error": "catch_up_first"}
            assert phone.read() == [] and blair.read() == ["from-blair"]
            until = time.monotonic() + 20
            while [d["account"] for d in operator("devices", None)["deletions"]] != ["alex"]:
                assert time.monotonic() < until
                time.sleep(.5)
            child.terminate()
            child.wait(timeout=20)
            child, epoch = serve()
            assert phone.read() == [] and "ok" in phone.write("from-phone", epoch)
            assert phone.read() == ["from-phone"] and blair.read() == ["from-blair"]
            child.terminate()
            child.wait(timeout=20)
            say("one request deletes what a person's app kept, also after a withdrawal, and nobody else's.")

            def restarted():
                """The program looks for old withdrawals right after every start."""
                child.terminate()
                child.wait(timeout=20)
                return serve()

            def deletions():
                return [d["position"] for d in operator("devices", None)["deletions"]]

            # Alex withdraws once more and does nothing else. A day too early, nothing happens.
            child, epoch = serve()
            before = deletions()
            for days in (0, 29):
                center.decide("alex", False)
                if days:
                    center.__exit__()
                    center.backdate(days)
                    center.__enter__()
                child, epoch = restarted()
                time.sleep(4)
                assert deletions() == before
                # Agreeing again in time keeps everything.
                center.decide("alex", True)
                assert phone.read() == ["from-phone"], days
            center.decide("alex", False)
            center.__exit__()
            center.backdate(30)
            # Nobody can be asked, so nothing is deleted.
            child, epoch = restarted()
            time.sleep(4)
            assert deletions() == before
            center.__enter__()
            child, epoch = restarted()
            until = time.monotonic() + 20
            while deletions() == before:
                assert time.monotonic() < until
                time.sleep(.5)
            center.decide("alex", True)
            assert phone.read() == [] and blair.read() == ["from-blair"]
            child.terminate()
            child.wait(timeout=20)
            say("30 days after a withdrawal the program deletes that person's data by itself, and not a day before; "
                "agreeing again in time keeps it.")

            # Identity does not know this key, so nobody can be checked and nobody gets in.
            configure(keys / "unregistered.key")
            serve()
            assert phone.ask("epoch") == {"error": "identity_unavailable"}
            say("the whole program drops a removed device, and admits nobody when it cannot prove who it is.")
        finally:
            if center.process and center.process.poll() is None:
                center.__exit__()
            for child in launchers:
                if child.poll() is None:
                    child.terminate()
                    child.wait(timeout=20)
                child.stdout.close()
