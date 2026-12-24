#!/usr/bin/env python3
"""Install, test, watch and remove one private trial. Made-up accounts only.

Everything lives in one private folder. The only things outside it are four
user service files, two containers, their networks and one local image. See README.md.
"""
import argparse
import base64
import calendar
from contextlib import contextmanager
import hashlib
from html.parser import HTMLParser
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

SOURCE = Path(__file__).resolve().parent
HOME = Path.home() / ".local/share/goreecloud/mesh-trial"
STATE, BIN = HOME / "state", HOME / "bin"
UNITS = Path.home() / ".config/systemd/user"
PREFIX, IMAGE = "goreecloud-mesh-trial", "goreecloud-identity-trial:local"
WARDVEIL, MESH, PROBE = (f"{PREFIX}-{n}" for n in ("wardveil.service", "mesh.service", "probe.timer"))
UNIT_FILES = (WARDVEIL, MESH, PROBE, f"{PREFIX}-probe.service")
BASE, WARDVEIL_PORT = "https://127.0.0.1:18843", 18845
SPACE, APP, CALLBACK = "trial", "mesh-trial-app", "http://127.0.0.1:18844/callback"
READER, OUTSIDER = "trial-reader", "trial-outsider"
MESH_SCOPE, OWNER_SCOPE, OTHER_SCOPE = "mesh.status.read", "wardveil.status.read", "relay.status.read"
ROUTE = "/v1/wardveil/status"
ADMIN = "trial-admin"
NOT_AN_ANSWER = (0, 401, 403, 503)  # 0 means that Mesh did not respond at all.


def fail(message):
    sys.exit("trial: " + message)


def run(*args, check=True, **kwargs):
    result = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=kwargs.pop("timeout", 300), **kwargs)
    if check and result.returncode:
        # Commands that handle secrets do not print them.
        fail(f"{Path(str(args[0])).name} {args[1] if len(args) > 1 else ''} failed: {(result.stderr or result.stdout)[-600:]}")
    return result.stdout


def user_services(*args, **kwargs):
    return run("systemctl", "--user", *args, **kwargs)


def compose(*args, **kwargs):
    env = {**os.environ, "TRIAL_UID": str(os.getuid()), "TRIAL_GID": str(os.getgid()), "TRIAL_STATE": str(STATE)}
    return run("docker", "compose", "-p", PREFIX, "-f", HOME / "compose.yaml", *args, env=env, timeout=900, **kwargs)


def private(path, text):
    """Write a file that only this account can read."""
    path = Path(path)
    part = path.with_name(path.name + ".part")
    with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as file:
        file.write(text)
    part.replace(path)


def load(name):
    return json.loads((STATE / name).read_text(encoding="utf-8"))


def digest(path):
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def surroundings():
    """What else runs here, to prove later that nothing else changed."""
    listeners = sorted({line.split()[3] for line in run("ss", "-ltnH").splitlines()})
    return {"listeners": listeners,
            "containers": sorted(run("docker", "ps", "--format", "{{.Names}}").split()),
            "networks": sorted(run("docker", "network", "ls", "--format", "{{.Name}}").split()),
            "failed": sorted(line.split()[0] for line in user_services("list-units", "--failed", "--plain", "--no-legend").splitlines())}


# --- Identity -----------------------------------------------------------------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class LoginForm(HTMLParser):
    action = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form" and attrs.get("id") == "kc-form-login":
            self.action = attrs.get("action")


def opener(*handlers):
    context = ssl.create_default_context(cafile=str(STATE / "identity/tls.crt"))
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), NoRedirect(), *handlers)


def request(path, *, form=None, payload=None, token=None, method=None, expected=(200,), client=None, headers_too=False):
    headers, data = {"Accept": "*/*"}, None
    if token:
        headers["Authorization"] = "Bearer " + token
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
    if payload is not None:
        data, headers["Content-Type"] = json.dumps(payload).encode(), "application/json"
    call = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with (client or opener()).open(call, timeout=15) as response:
            status, body, got = response.status, response.read(), response.headers
    except urllib.error.HTTPError as error:
        with error:
            status, body, got = error.code, error.read(), error.headers
    if status not in expected:
        raise RuntimeError(f"Identity answered {status} for {path.split('?')[0]}")
    return (body, got) if headers_too else body


def endpoint(name):
    return f"/realms/{SPACE}/protocol/openid-connect/{name}"


def admin(path="", **kwargs):
    token = json.loads(request("/realms/master/protocol/openid-connect/token", form={
        "grant_type": "password", "client_id": "admin-cli", "username": ADMIN, "password": load("secrets.json")["admin"]}))["access_token"]
    return request("/admin/realms" + path, token=token, **kwargs)


def identity_up(limit=240):
    for _ in range(limit):
        try:
            request("/realms/master/.well-known/openid-configuration")
            return
        except (OSError, RuntimeError, http.client.HTTPException):
            time.sleep(1)
    fail("Identity did not start. See: docker logs " + PREFIX + "-identity-1")


def sign_in(name, scope="openid " + MESH_SCOPE):
    """Sign one made-up person in through Identity's own page."""
    verifier, state = secrets.token_urlsafe(48), secrets.token_urlsafe(24)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    browser = opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    form = LoginForm()
    form.feed(request(endpoint("auth") + "?" + urllib.parse.urlencode({
        "client_id": APP, "response_type": "code", "scope": scope, "redirect_uri": CALLBACK, "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256"}), client=browser).decode())
    action = urllib.parse.urlsplit(urllib.parse.urljoin(BASE, form.action or ""))
    if not form.action or f"{action.scheme}://{action.netloc}" != BASE:
        raise RuntimeError("Identity showed no sign-in form")
    _, headers = request(action.path + "?" + action.query, client=browser, expected=(302,), headers_too=True,
                         form={"username": name, "password": load("secrets.json")[name]})
    back = urllib.parse.urlsplit(headers["Location"])
    answer = urllib.parse.parse_qs(back.query)
    if back._replace(query="", fragment="").geturl() != CALLBACK or answer.get("state") != [state] or len(answer.get("code", [])) != 1:
        raise RuntimeError("unexpected answer to the sign-in")
    return json.loads(request(endpoint("token"), form={"grant_type": "authorization_code", "client_id": APP, "redirect_uri": CALLBACK,
                                                       "code": answer["code"][0], "code_verifier": verifier}))


def sign_out(tokens):
    request(endpoint("logout"), form={"client_id": APP, "refresh_token": tokens["refresh_token"]}, expected=(204,))


# --- The read -----------------------------------------------------------------

class PrivateSocket(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("mesh", timeout=15)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(STATE / "run/mesh.sock"))


def read(token=None):
    """Ask Mesh once. Return the HTTP status and the state."""
    connection = PrivateSocket()
    try:
        connection.request("GET", ROUTE, headers={"Authorization": "Bearer " + token} if token else {})
        response = connection.getresponse()
        return response.status, json.loads(response.read()).get("state")
    except (OSError, http.client.HTTPException, ValueError):
        return 0, None
    finally:
        connection.close()


def at_wardveil(token):
    connection = http.client.HTTPConnection("127.0.0.1", WARDVEIL_PORT, timeout=15)
    try:
        connection.request("GET", "/v1/status", headers={"Authorization": "Bearer " + token})
        return connection.getresponse().status
    finally:
        connection.close()


# --- Commands -----------------------------------------------------------------

def install(args):
    if HOME.exists():
        fail(f"{HOME} already exists. Use remove first")
    for name in UNIT_FILES:
        if (UNITS / name).exists():
            fail(f"{name} already exists")
    if run("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={PREFIX}").strip():
        fail("containers of an earlier trial still exist")
    before = surroundings()
    for port in (18843, WARDVEIL_PORT):
        if any(address.endswith(f":{port}") for address in before["listeners"]):
            fail(f"port {port} is in use")
    parts = {"identity.zip": args.identity_zip, "owner-read": args.owner_read, "wardveil": args.wardveil, "client-key": args.client_key}
    for path in (*parts.values(), args.worker_recovery):
        if not Path(path).exists():
            fail(f"{path} does not exist")
    os.umask(0o077)
    for folder in (HOME, BIN, STATE, HOME / "lib", HOME / "image", STATE / "database", STATE / "database-secrets", STATE / "identity",
                   STATE / "journal", STATE / "logs", STATE / "run", STATE / "workers", STATE / "keys"):
        folder.mkdir(parents=True, mode=0o700)
    private(STATE / "before.json", json.dumps(before, indent=2))
    private(STATE / "limits.json", json.dumps({"memory_gb": args.min_memory_gb, "disk_gb": args.min_disk_gb}))

    for name in ("owner-read", "wardveil", "client-key"):
        shutil.copyfile(parts[name], BIN / name)
        (BIN / name).chmod(0o700)
    shutil.copytree(args.worker_recovery, HOME / "worker-recovery", ignore=shutil.ignore_patterns("test_*", "__pycache__", "*.md"))
    for name in ("trial.py", "compose.yaml"):
        shutil.copyfile(SOURCE / name, HOME / name)
    for name in ("service_access.py", "client_registration.py"):
        shutil.copyfile(SOURCE.parent / "integrations/oidc" / name, HOME / "lib" / name)
    shutil.copyfile(SOURCE / "Containerfile", HOME / "image/Containerfile")
    with zipfile.ZipFile(parts["identity.zip"]) as archive:
        roots = {name.split("/")[0] for name in archive.namelist()}
        if len(roots) != 1 or ".." in roots:
            fail("unexpected layout of the Identity ZIP")
        archive.extractall(HOME / "image")
    (HOME / "image" / roots.pop()).rename(HOME / "image/identity")
    for path in (HOME / "image/identity/bin").glob("*.sh"):
        path.chmod(0o755)
    built = [HOME / "trial.py", HOME / "compose.yaml", HOME / "image/Containerfile", *BIN.iterdir(), *(HOME / "lib").iterdir(), *(HOME / "worker-recovery").iterdir()]
    sums = {str(p.relative_to(HOME)): digest(p) for p in sorted(built)}
    private(STATE / "checksums.json", json.dumps({"identity.zip": digest(parts["identity.zip"]), **sums}, indent=2))

    # The certificate only has to prove itself to this machine's own programs.
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=127.0.0.1",
        "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", STATE / "identity/tls.key", "-out", STATE / "identity/tls.crt")
    words = {name: secrets.token_urlsafe(36) for name in ("admin", "database", "root", READER, OUTSIDER, "ingest", "events")}
    private(STATE / "secrets.json", json.dumps(words))
    private(STATE / "database-secrets/password", words["database"])
    private(STATE / "database-secrets/root-password", words["root"])
    private(STATE / "identity/identity.conf", "\n".join((
        "db-url=jdbc:mariadb://database:3306/identity?sslMode=disable", "db-username=identity", "db-password=" + words["database"],
        # One server. Without the cache line the engine looks for others, and can lock itself out after a restart.
        "hostname=" + BASE, "cache=local", "http-enabled=false", "https-port=18843",
        "https-certificate-file=/run/trial/tls.crt", "https-certificate-key-file=/run/trial/tls.key",
        "bootstrap-admin-username=" + ADMIN, "bootstrap-admin-password=" + words["admin"],
        # Identity's event log names people. The trial keeps no names.
        "log-level=warn,org.keycloak.events:off")) + "\n")
    private(STATE / "wardveil.env", f"WARDVEIL_LISTEN=127.0.0.1:{WARDVEIL_PORT}\nWARDVEIL_DATA_DIR={STATE}/journal/data\n"
            f"WARDVEIL_INGEST_TOKEN={words['ingest']}\nWARDVEIL_READ_TOKEN={words['events']}\nWARDVEIL_STATUS_CALLERS={STATE}/callers.json\n")
    for name in ("mesh", "wardveil"):
        private(STATE / f"keys/{name}.public.json", run(BIN / "client-key", "new", "--out", STATE / f"keys/{name}.key"))
    run("/usr/bin/python3", "-I", "-B", HOME / "worker-recovery/worker_coordinator.py", "--initialize", STATE / "workers/trial")
    compose("build", "--quiet")
    shutil.rmtree(HOME / "image/identity")  # Now in the image.
    UNITS.mkdir(parents=True, exist_ok=True)
    for name in UNIT_FILES:
        (UNITS / name).write_text((SOURCE / "units" / name).read_text(encoding="utf-8").replace("@HOME@", str(HOME)), encoding="utf-8")
    user_services("daemon-reload")
    run("systemd-analyze", "--user", "verify", *(UNITS / name for name in UNIT_FILES))
    print("Installed. Nothing is running yet.")


def verify_files():
    known = load("checksums.json")
    for name, want in known.items():
        if name != "identity.zip" and digest(HOME / name) != want:
            fail(f"{name} changed since it was installed")


def create_accounts():
    """Runs once. Uses the same registration records that Identity's tests check."""
    sys.path.insert(0, str(HOME / "lib"))
    from service_access import CALLER_NETWORK_CLAIMS, build_api, build_person_client, build_scope
    words = load("secrets.json")
    public = {name: load(f"keys/{name}.public.json") for name in ("mesh", "wardveil")}
    admin(expected=(201,), payload={"realm": SPACE, "enabled": True, "registrationAllowed": False, "bruteForceProtected": True, "users": [
        {"username": name, "enabled": True, "email": name + "@example.invalid", "emailVerified": True, "firstName": "Made", "lastName": "Up",
         "credentials": [{"type": "password", "value": words[name], "temporary": False}]} for name in (READER, OUTSIDER)]})
    at = "/" + SPACE
    shared, = [s for s in json.loads(admin(at + "/client-scopes")) if s["name"] == "service_account"]
    for mapper in shared["protocolMappers"]:
        if mapper["config"].get("claim.name") in CALLER_NETWORK_CLAIMS:
            admin(f"{at}/client-scopes/{shared['id']}/protocol-mappers/models/{mapper['id']}", method="DELETE", expected=(204,))
    # An audience names its service, so an owner comes before a service that calls it.
    for path, record in (("/clients", build_api("wardveil", public_keys=public["wardveil"])), ("/clients", build_api("relay")),
                         ("/client-scopes", build_scope(OWNER_SCOPE)), ("/clients", build_api("mesh", [OWNER_SCOPE], public["mesh"])),
                         ("/client-scopes", build_scope(MESH_SCOPE)), ("/client-scopes", build_scope(OTHER_SCOPE)),
                         ("/clients", build_person_client(APP, "native", CALLBACK, [MESH_SCOPE, OTHER_SCOPE]))):
        if path == "/clients":
            record = {**record, "enabled": record["clientId"] != "relay-api"}
        admin(at + path, payload=record, expected=(201,))
    people = {}
    for name in (READER, OUTSIDER):
        found, = json.loads(admin(f"{at}/users?" + urllib.parse.urlencode({"username": name, "exact": "true"})))
        people[name] = found["id"]
    issuer, ca = f"{BASE}/realms/{SPACE}", str(STATE / "identity/tls.crt")
    private(STATE / "callers.json", json.dumps({"issuer": issuer, "key_file": str(STATE / "keys/wardveil.key"), "ca_file": ca,
                                              "intermediaries": ["mesh-api"], "readers": [people[READER]]}))
    private(STATE / "mesh.json", json.dumps({
        "issuer": issuer, "ca_file": ca, "key_file": str(STATE / "keys/mesh.key"), "callers": {APP: "person"}, "allow": list(people.values()),
        "owner_url": f"http://127.0.0.1:{WARDVEIL_PORT}", "recovery_dir": str(HOME / "worker-recovery"), "state_root": str(STATE / "workers"),
        "socket": str(STATE / "run/mesh.sock")}))
    private(STATE / "people.json", json.dumps(people))


def start(args):
    if not HOME.exists():
        fail("not installed")
    if (STATE / "STOPPED").exists():
        fail("the trial stopped itself: " + (STATE / "STOPPED").read_text().strip())
    verify_files()
    compose("up", "--detach", "--no-build")
    identity_up()
    if not (STATE / "people.json").exists():
        create_accounts()
    user_services("enable", "--now", WARDVEIL, MESH)
    reader = Person(READER)
    reader.eventually()
    reader.leave()
    if args.watch:
        user_services("enable", "--now", PROBE)
    print("Running." + (" One allowed and one refused read every 15 minutes." if args.watch else ""))


def stop(_=None):
    user_services("disable", "--now", PROBE, MESH, WARDVEIL, check=False)
    compose("stop")
    print("Stopped. Files are kept.")


class Person:
    """A signed-in made-up person. Tokens last five minutes, so sign in again when needed."""

    def __init__(self, name, scope="openid " + MESH_SCOPE):
        self.tokens = sign_in(name, scope)
        self.token = self.tokens["access_token"]

    def leave(self):
        sign_out(self.tokens)

    def eventually(self, limit=120):
        """Wait for one good answer. Mesh allows 16 reads a minute and pauses after failures."""
        for _ in range(limit // 2):
            status, state = read(self.token)
            if status == 200:
                return state
            if status not in NOT_AN_ANSWER:
                raise AssertionError(status)
            time.sleep(2)
        raise AssertionError(f"no answer after {limit} seconds, last status {status}")


def arrive(name, limit=180):
    """Sign in as soon as Identity and its database allow it."""
    for _ in range(limit // 2):
        try:
            return Person(name)
        except (OSError, RuntimeError, http.client.HTTPException):
            time.sleep(2)
    raise AssertionError(f"nobody could sign in for {limit} seconds")


def main_process(name):
    """The process number of a service or container, or 0 if it is not running."""
    if name.endswith(".service"):
        return int(user_services("show", name, "-p", "MainPID", "--value"))
    return int(run("docker", "inspect", "-f", "{{.State.Pid}}", f"{PREFIX}-{name}-1"))


def crash(name):
    """Kill one part without warning, then wait until it is started again by itself."""
    old = main_process(name)
    assert old > 1, name + " is not running"
    os.kill(old, signal.SIGKILL)
    for _ in range(120):
        if main_process(name) not in (0, old):
            return
        time.sleep(0.5)
    raise AssertionError(name + " did not start again")


def halt(reason):
    private(STATE / "STOPPED", time.strftime("%Y-%m-%dT%H:%M:%SZ ", time.gmtime()) + reason + "\n")
    stop()
    fail("STOPPED: " + reason)


def probe(_=None):
    """One allowed and one refused read. Stops the trial on a safety limit."""
    if (STATE / "STOPPED").exists():
        fail("the trial already stopped itself")
    limits = load("limits.json")
    available = next(int(line.split()[1]) for line in Path("/proc/meminfo").read_text().splitlines() if line.startswith("MemAvailable")) / 2**20
    free = shutil.disk_usage(HOME).free / 2**30
    result = {}
    for name in (READER, OUTSIDER):
        started = time.monotonic()
        try:
            person = Person(name)
            result[name], _ = read(person.token)
            person.leave()
        except (OSError, RuntimeError, http.client.HTTPException):
            result.setdefault(name, 0)
        result[name + "_ms"] = round((time.monotonic() - started) * 1000)
    line = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "allowed": result[READER], "refused": result[OUTSIDER],
            "allowed_ms": result[READER + "_ms"], "memory_gb": round(available, 1), "disk_gb": round(free, 1)}
    with open(os.open(STATE / "results.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8") as file:
        file.write(json.dumps(line) + "\n")
    if result[OUTSIDER] not in NOT_AN_ANSWER:
        halt("a refused person got an answer")
    if available < limits["memory_gb"]:
        halt("free memory is below the limit")
    if free < limits["disk_gb"]:
        halt("free disk space is below the limit")
    print(json.dumps(line))


def logs():
    text = "".join(path.read_text(encoding="utf-8", errors="replace") for path in (STATE / "logs").iterdir())
    for name in ("identity", "database"):
        done = subprocess.run(["docker", "logs", f"{PREFIX}-{name}-1"], capture_output=True, text=True, timeout=60)
        text += done.stdout + done.stderr
    results = STATE / "results.jsonl"
    return text + (results.read_text(encoding="utf-8") if results.exists() else "")


def names_and_secrets():
    """Return what the logs must not hold, but do. Never returns the value itself."""
    text = logs()
    if '"msg":"read"' not in text:
        raise AssertionError("the logs were not collected")
    found = [name for name, value in {**load("secrets.json"), **load("people.json")}.items() if value in text]
    found += ["account name " + name for name in (READER, OUTSIDER, "@example.invalid") if name in text]
    if "eyJ" in text:
        found.append("a token")
    for key in (STATE / "keys").glob("*.key"):
        if key.read_text().splitlines()[1] in text:
            found.append(key.name)
    return found


def score(lines, now):
    """Success rate. A read that should have happened but did not counts as failed."""
    if not lines:
        return {"days": 0, "reads": 0, "missing": 0, "allowed_percent": None}
    first = calendar.timegm(time.strptime(lines[0]["time"], "%Y-%m-%dT%H:%M:%SZ"))
    missing = max(0, int((now - first) // 900) - len(lines))
    good = sum(line["allowed"] == 200 for line in lines)
    return {"days": round((now - first) / 86400, 2), "reads": len(lines), "missing": missing,
            "allowed_percent": round(100 * good / (len(lines) + missing), 2)}


def report(_=None):
    lines = [json.loads(line) for line in (STATE / "results.jsonl").read_text().splitlines()] if (STATE / "results.jsonl").exists() else []
    leaked = sum(line["refused"] not in NOT_AN_ANSWER for line in lines)
    summary = {
        **score(lines, time.time()),
        "refused_answered": leaked, "first": lines[0]["time"] if lines else None, "last": lines[-1]["time"] if lines else None,
        "slowest_ms": max((line["allowed_ms"] for line in lines), default=None),
        "found_in_logs": names_and_secrets(), "stopped_itself": (STATE / "STOPPED").exists(),
        "restarts": {name: int(user_services("show", name, "-p", "NRestarts", "--value").strip() or 0) for name in (WARDVEIL, MESH)}}
    summary["pass_so_far"] = bool(lines) and summary["allowed_percent"] >= 99 and not leaked and not summary["found_in_logs"] and not summary["stopped_itself"]
    print(json.dumps(summary, indent=2))
    return summary


def remove(_=None):
    if not HOME.exists():
        fail("not installed")
    before, started = load("before.json"), time.monotonic()
    user_services("disable", "--now", PROBE, MESH, WARDVEIL, check=False)
    compose("down", "--volumes", "--remove-orphans", "--timeout", "30")
    run("docker", "image", "rm", IMAGE, check=False)
    for name in UNIT_FILES:
        (UNITS / name).unlink(missing_ok=True)
    user_services("daemon-reload")
    user_services("reset-failed", *UNIT_FILES, check=False)
    shutil.rmtree(HOME)
    after = surroundings()
    gone = {key: sorted(set(before[key]) - set(after[key])) for key in before}
    new = {key: sorted(set(after[key]) - set(before[key])) for key in before}
    left = [str(p) for p in (HOME, *(UNITS / n for n in UNIT_FILES)) if p.exists()]
    left += run("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={PREFIX}").split()
    left += run("docker", "image", "ls", "-q", IMAGE).split()
    if left:
        fail(f"left behind: {left}")
    print(json.dumps({"removed_in_seconds": round(time.monotonic() - started), "no_longer_here": gone, "new_here": new}))
    return new, gone


# --- Pass or fail -------------------------------------------------------------

@contextmanager
def step(name):
    began = time.monotonic()
    yield
    print(f"PASS {name} ({time.monotonic() - began:.0f}s)", flush=True)


def never_an_answer(token, times=3):
    for _ in range(times):
        status, state = read(token)
        assert status in NOT_AN_ANSWER and state is None, status
        time.sleep(0.5)


def mesh_client(record):
    """Apply changed public keys to Mesh's registration, as an administrator would."""
    now, = json.loads(admin(f"/{SPACE}/clients?clientId=mesh-api"))
    admin(f"/{SPACE}/clients/{now['id']}", method="PUT", expected=(204,), payload={**now, "attributes": {**now["attributes"], **record["attributes"]}})


def check(args):
    sys.path.insert(0, str(HOME / "lib"))
    from service_access import build_api
    if user_services("is-active", PROBE, check=False).strip() == "active":
        fail("pause the regular reads first: systemctl --user stop " + PROBE)
    began = time.monotonic()
    kept = Person(READER)

    with step("the listed person gets an answer"):
        assert kept.eventually() == "ready"
    with step("the outsider, anonymous calls and tokens for another service are refused"):
        outsider, other = Person(OUTSIDER), Person(READER, "openid " + OTHER_SCOPE)
        assert read(outsider.token) == (403, None)
        assert read() == (401, None) and read("opaque") == (401, None)
        assert read(other.token) == (401, None) and read(kept.tokens["id_token"]) == (401, None)
        assert at_wardveil(kept.token) == 401, "Wardveil must refuse a token made for Mesh"
        outsider.leave()
        other.leave()
    with step("signing out ends access"):
        leaving = Person(READER)
        leaving.eventually()
        leaving.leave()
        assert read(leaving.token) == (401, None)
    with step("signing out during a read hides the answer"):
        for _ in range(3):
            leaving, got = Person(READER), []
            reading = threading.Thread(target=lambda token=leaving.token, got=got: got.append(read(token)))
            user_services("kill", "--signal=STOP", WARDVEIL)
            try:
                reading.start()
                time.sleep(0.5)  # Mesh has asked Wardveil, which cannot answer yet.
                assert reading.is_alive(), "the read ended before the sign-out"
                leaving.leave()
            finally:
                user_services("kill", "--signal=CONT", WARDVEIL)
            reading.join(20)
            assert len(got) == 1 and got[0][0] in NOT_AN_ANSWER and got[0][1] is None, got
    with step("stopping Wardveil causes refusals, then it recovers"):
        person = Person(READER)
        user_services("stop", WARDVEIL)
        never_an_answer(person.token)
        user_services("start", WARDVEIL)
        person.eventually()
    with step("stopping Mesh causes no answer, then it recovers"):
        user_services("stop", MESH)
        never_an_answer(person.token)
        user_services("start", MESH)
        person.eventually()
        person.leave()
    with step("Mesh recovers after being killed in the middle of reads"):
        person = Person(READER)
        interrupted = 0
        for delay in (0.01, 0.03, 0.05, 0.08, 0.12):
            got = []
            reading = threading.Thread(target=lambda got=got: got.append(read(person.token)))
            reading.start()
            time.sleep(delay)
            user_services("kill", "--signal=KILL", MESH)
            reading.join(20)
            interrupted += got[0][0] == 0  # Mesh was running, so no response means that the kill cut the read off.
            fresh = Person(READER)
            fresh.eventually()
            fresh.leave()
        print(f"     {interrupted} of 5 reads were cut off")
        assert interrupted >= 2, "the kills came too late to test anything"
        person.leave()
    with step("stopping Identity causes refusals, then everything recovers"):
        person = Person(READER)
        compose("stop", "identity")
        never_an_answer(person.token)
        user_services("restart", MESH, "--no-block")  # It must wait for Identity, not give up.
        time.sleep(12)
        never_an_answer(person.token)
        compose("start", "identity")
        identity_up()
        person = Person(READER)
        person.eventually()
        person.leave()
    with step("the database restarts without losing accounts"):
        compose("restart", "database", "identity")
        identity_up()
        person = Person(READER)
        person.eventually()
        person.leave()
    for part in (WARDVEIL, "database", "identity"):
        with step(f"{part.removeprefix(PREFIX + '-').removesuffix('.service')} comes back by itself after a sudden crash"):
            crash(part)
            person = arrive(READER)
            assert person.eventually() == "ready"
            outsider = arrive(OUTSIDER)
            assert read(outsider.token)[0] in NOT_AN_ANSWER
            outsider.leave()
            person.leave()
    with step("a new key works and the old one stops at once"):
        key, old, new = STATE / "keys/mesh.key", STATE / "keys/mesh-old.key", STATE / "keys/mesh-new.key"
        fresh = json.loads(run(BIN / "client-key", "new", "--out", new))
        shutil.copyfile(key, old)
        old.chmod(0o600)
        both = json.loads(run(BIN / "client-key", "public", "--key", old, "--next", new))
        mesh_client(build_api("mesh", [OWNER_SCOPE], both))
        person = Person(READER)
        person.eventually()  # Still the old key, during the overlap.
        os.replace(new, key)
        user_services("restart", MESH)
        person.eventually()
        mesh_client(build_api("mesh", [OWNER_SCOPE], fresh))
        person.leave()
        person = Person(READER)
        person.eventually()
        shutil.copyfile(key, new)
        new.chmod(0o600)
        os.replace(old, key)
        user_services("restart", MESH)
        time.sleep(3)
        never_an_answer(person.token)
        os.replace(new, key)
        private(STATE / "keys/mesh.public.json", json.dumps(fresh))
        user_services("restart", MESH)
        person.eventually()
        person.leave()
    if args.expiry:
        with step("an expired token is refused"):
            time.sleep(max(0, 307 - (time.monotonic() - began)))
            assert read(kept.token) == (401, None)
    with step("only this machine can reach the trial"):
        before, now = load("before.json"), surroundings()
        added = set(now["listeners"]) - set(before["listeners"])
        assert added == {"127.0.0.1:18843", f"127.0.0.1:{WARDVEIL_PORT}"}, added
        for key in ("containers", "networks"):
            assert set(before[key]) <= set(now[key]), key
        assert set(now["failed"]) <= set(before["failed"]), now["failed"]
        # Identity has no way out to the internet.
        out = subprocess.run(["docker", "exec", f"{PREFIX}-identity-1", "bash", "-c", "timeout 5 bash -c '</dev/tcp/1.1.1.1/443'"], capture_output=True, timeout=30)
        assert out.returncode != 0, "Identity reached the internet"
    with step("the logs name nobody and hold no secret"):
        assert names_and_secrets() == []
    print("ALL CHECKS PASSED", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    installing = commands.add_parser("install")
    for name in ("identity-zip", "owner-read", "worker-recovery", "wardveil", "client-key"):
        installing.add_argument("--" + name, required=True)
    installing.add_argument("--min-memory-gb", type=float, default=3)
    installing.add_argument("--min-disk-gb", type=float, default=20)
    commands.add_parser("start").add_argument("--watch", action="store_true")
    commands.add_parser("check").add_argument("--expiry", action="store_true")
    for name in ("probe", "report", "stop", "remove"):
        commands.add_parser(name)
    args = parser.parse_args()
    {"install": install, "start": start, "check": check, "probe": probe, "report": report, "stop": stop, "remove": remove}[args.command](args)


if __name__ == "__main__":
    main()
