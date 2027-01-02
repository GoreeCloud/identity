#!/usr/bin/env python3
"""The reviewed list of apps, without a running server."""
import base64
import contextlib
import copy
import hashlib
import json
from pathlib import Path
import re
import tempfile
import time
import unittest
import unittest.mock

import identity


def key(letter):
    public = {"crv": "P-256", "kty": "EC", "x": letter * 43, "y": letter * 43}
    name = base64.urlsafe_b64encode(hashlib.sha256(json.dumps(public, separators=(",", ":"), sort_keys=True).encode()).digest()).decode().rstrip("=")
    return {**public, "kid": name, "alg": "ES256", "use": "sig"}


class Live:
    """Answers the way the engine does, with its own additions."""

    def __init__(self, scopes, clients, roles=None):
        parts = {n: next(m["config"]["usermodel.clientRoleMapping.clientId"] for m in c["protocolMappers"] if m["name"] == "own-roles")
                 for n, c in clients.items() if roles and any(m["name"] == "own-roles" for m in c.get("protocolMappers", ()))}
        self.answers = {"/clients": [{**copy.deepcopy(c), "id": n, "attributes": {**c["attributes"], "realm_client": "false", "client.secret.creation.time": "1"},
                                      "authenticationFlowBindingOverrides": {}} for n, c in clients.items()],
                        "/client-scopes": [{**copy.deepcopy(s), "id": n} for n, s in scopes.items()],
                        # A program's own account, with the one role that the list gives it.
                        **{path: answer for n, of in parts.items() if clients[n]["serviceAccountsEnabled"] for path, answer in (
                            (f"/clients/{n}/service-account-user", {"id": "account-of-" + n}),
                            (f"/users/account-of-{n}/role-mappings", {"realmMappings": [{"name": "default-roles"}], "clientMappings": {of: {"mappings": [{"name": roles["user"]}]}}}))},
                        **{f"/clients/{n}/roles": [{"name": role} for role in (roles or {}).values()] for n in clients},
                        **{f"/clients/{n}/scope-mappings": {"clientMappings": {of: {"mappings": [{"name": role} for role in roles.values()]}}} for n, of in parts.items() if n != of}}

    def get(self, path):
        return copy.deepcopy(self.answers[path])


class Guide(unittest.TestCase):
    """The questions of setup, without installing anything."""

    def answer(self, *given, tty=True, **options):
        given, said = iter(given), []

        def reply(question):
            said.append(question)
            answer = next(given)
            if answer is KeyboardInterrupt:
                raise KeyboardInterrupt
            return answer
        args = identity.argparse.Namespace(**{"host": None, "identity_zip": None, "client_key": None, "entrance": None, "again": False, "no_tips": False, **options})
        with unittest.mock.patch("builtins.input", reply), unittest.mock.patch("builtins.print", lambda *what, **_: said.append(" ".join(map(str, what)))), unittest.mock.patch.object(identity.sys, "stdin", unittest.mock.Mock(isatty=lambda: tty)):
            try:
                identity.setup(args)
            except SystemExit as error:
                said.append(f"ended: {error.code}")
        return "\n".join(said), args

    def test_it_asks_until_the_answers_are_usable(self):
        with tempfile.TemporaryDirectory() as folder:
            file, done = Path(folder) / "file", []
            file.write_text("x")
            home = Path(folder) / "home"

            def install(args):
                done.append(("install", args.host))
                (home / "state/handover").mkdir(parents=True)
                (home / "state/admin").mkdir()
                (home / "state/settings.json").write_text(json.dumps({"host": args.host}))

            def start():
                done.append(("start",))
                (home / "state/ready").write_text("")
            made = []
            with unittest.mock.patch.multiple(identity, HOME=home, install=install, start=start, missing_programs=lambda: [], everyone=lambda _: made, operator=lambda: None, library=lambda: identity.sys.path.insert(0, str(identity.SOURCE.parent / "integrations/oidc")),
                                              add=lambda args: (done.append(("add", args.name, args.email, args.first, args.last)), made.append({"username": args.name})), contact=lambda args: done.append(("contact", args.email)), answers=lambda host: len(done) > 5):
                text, _ = self.answer(str(file), "nowhere", str(file), str(file), "https://identity.example.org", "identity.example.org", "Alex", "", "Morgan", "Al", "alex", "alex@", "alex@example.org", "n")
                self.assertEqual(done, [("install", "identity.example.org"), ("start",), ("add", "alex", "alex@example.org", "Alex", "Morgan"), ("contact", "alex@example.org")])
                for part in ("There is no such file.", "Only the name", "Please type something here.", "3 or more lowercase letters", "One email address, please.", "alex.txt", "Run setup again to go on."):
                    self.assertIn(part, text)
                self.assertNotIn("word: ", text)

                # The next time it goes on with the web server, and believes only what it sees.
                self.assertIn("Stopped. Run setup again", self.answer(KeyboardInterrupt)[0])
                done.append("the address works now")
                self.assertIn("does not lead to this server's Identity yet", self.answer("y", "n")[0])
                done.append("really")
                text = self.answer("")[0]
                self.assertIn("It works.", text)
                self.assertNotIn("First name", text)
                self.assertIn("Everything is set up: https://identity.example.org/", self.answer()[0])
                self.assertIn("docker network connect", self.answer("n", again=True)[0])

    def test_only_this_very_server_counts(self):
        keys = lambda *names: json.dumps({"keys": [{"kid": name} for name in names]}).encode()  # noqa: E731
        for there, here, wanted in ((keys("a", "b"), keys("b", "a"), True), (keys("other"), keys("a", "b"), False), (b"<html>", keys("a"), False), (b"[]", keys("a"), False), (OSError(), keys("a"), False), (keys("a"), RuntimeError(), False)):
            page = unittest.mock.MagicMock()
            page.__enter__.return_value.read.return_value = there
            with unittest.mock.patch.object(identity.urllib.request, "urlopen", side_effect=there if isinstance(there, OSError) else None, return_value=page) as opened, \
                    unittest.mock.patch.object(identity, "request", side_effect=here if isinstance(here, RuntimeError) else None, return_value=here):
                self.assertIs(identity.answers("identity.example.org"), wanted, there)
                self.assertTrue(opened.call_args[0][0].startswith("https://identity.example.org/"))

    def test_without_a_terminal_it_asks_nothing(self):
        self.assertIn("needs a terminal", self.answer(tty=False)[0])

    def test_it_names_what_is_missing(self):
        with tempfile.TemporaryDirectory() as folder, unittest.mock.patch.multiple(identity, HOME=Path(folder) / "none", missing_programs=lambda: ["Docker Compose"]):
            text = self.answer()[0]
        self.assertIn("  - Docker Compose", text)
        self.assertIn("ended: 1", text)

    def test_a_tip_shows_once_and_can_be_switched_off(self):
        with tempfile.TemporaryDirectory() as folder, unittest.mock.patch.object(identity, "HOME", Path(folder)):
            (Path(folder) / "state").mkdir()
            said = []
            with unittest.mock.patch("builtins.print", lambda *what, **_: said.append(what)), unittest.mock.patch.object(identity.sys, "stdout", unittest.mock.Mock(isatty=lambda: False)):
                identity.tip("backup", "x")
            self.assertEqual(said, [], "a script gets no tips")
            with unittest.mock.patch("builtins.print", lambda *what, **_: said.append(what)), unittest.mock.patch.object(identity.sys, "stdout", unittest.mock.Mock(isatty=lambda: True)):
                identity.tip("backup", "x")
                identity.tip("backup", "x")
                self.assertEqual(len(said), 1)
            self.answer(no_tips=True)
            with unittest.mock.patch("builtins.print", lambda *what, **_: said.append(what)), unittest.mock.patch.object(identity.sys, "stdout", unittest.mock.Mock(isatty=lambda: True)):
                identity.tip("browser", "x")
            self.assertEqual(len(said), 1)


class Engine:
    """Keeps what it is told, for the few requests that say who may use an app."""

    def __init__(self, *people, **clients):
        self.people, self.roles, self.held, self.steps, self.out, self.more, self.forgets = list(people), {}, {}, [], [], {}, False
        self.clients = {name.replace("_", "-"): attributes for name, attributes in clients.items()}

    def get(self, path):
        if path.startswith("/clients?clientId="):
            name = path.split("=")[1]
            return [{"id": name, "clientId": name, "enabled": True, "attributes": dict(self.clients[name])}] if name in self.clients else []
        if path.startswith("/users?first="):
            return [{"id": name, "username": name, "requiredActions": []} for name in self.people] if "first=0&" in path else []
        if path.startswith("/users?"):
            name = identity.urllib.parse.parse_qs(path.split("?")[1])["username"][0]
            return [{"id": name, "username": name}] if name in self.people else []
        if path.endswith("/roles"):
            return [{"name": role} for role in sorted(self.roles.get(path.split("/")[2], ()))]
        raise AssertionError(path)

    def __call__(self, path, payload=None, method=None, expected=(200,)):
        parts = path.split("/")[2:]
        if parts == ["paused"]:
            return '{"disabled": false}'
        if parts[0] == "users" and len(parts) == 2:
            if method == "PUT":
                self.steps.append("end")
                self.more[parts[1]] = {} if self.forgets else payload["attributes"]
                return ""
            return json.dumps({"id": parts[1], "username": parts[1], "requiredActions": [], "attributes": self.more.get(parts[1], {})})
        if parts[0] == "users" and parts[2] == "logout":
            self.out.append(parts[1])
        elif parts[0] == "users":
            held = self.held.setdefault((parts[1], parts[-1]), set())
            if payload is None:
                return json.dumps([{"name": role} for role in sorted(held)])
            self.steps.append("take" if method == "DELETE" else "give")
            (held.difference_update if method == "DELETE" else held.update)(role["name"] for role in payload)
        elif len(parts) == 2 and method == "PUT":
            self.steps.append("record")
            self.clients[parts[1]] = {n: v for n, v in payload["attributes"].items() if v}
        elif parts[2] == "roles" and method == "DELETE":
            self.roles[parts[1]].discard(parts[3])
            for (_, client), held in self.held.items():
                if client == parts[1]:
                    held.discard(parts[3])
        elif parts[2] == "roles":
            self.roles.setdefault(parts[1], set()).add(payload["name"])
        else:
            raise AssertionError((path, method))
        return ""


class Chosen(unittest.TestCase):
    """An app that was open to everybody becomes one for the people whom the owner chooses."""
    APPS = {"ai": "ai-android", "goreeshield": "shield-web", "notify": "notify-android", "work": "work-web"}

    def do(self, engine, command, knows=True, **args):
        said = []

        @contextlib.contextmanager
        def let_in():
            engine.steps.append("restart")
            yield engine
        args = {"app": "notify", "yes": True, "undo": False, "admin": False, **args}
        with unittest.mock.patch.multiple(identity, operator=lambda: engine, full_access=let_in, put_account=lambda _: engine.steps.append("my account"), engine_turns_away=lambda: knows), \
                unittest.mock.patch("builtins.print", lambda *what, **_: said.append(" ".join(map(str, what)))):
            try:
                getattr(identity, command)(identity.argparse.Namespace(**args))
            except SystemExit as error:
                said.append(f"ended: {error.code}")
        return "\n".join(said)

    def test_no_app_is_open_to_everybody(self):
        own_list = {"search", "dav", "dav-admin", "contacts", "mesh", "aimesh"}  # Contacts goes by the list of DAV.
        for name, app in identity.approved_apps().items():
            if identity.only_programs(app):
                continue
            with self.subTest(name):
                self.assertEqual("roles" in app, name not in own_list)
                self.assertTrue(any(what.startswith("be used only by ") for what in app["may"]), "the owner is told")
                self.assertEqual(identity.by_choice(app), name in self.APPS)
                if name in self.APPS:
                    web = identity.people_client(app)
                    self.assertEqual(web, self.APPS[name])
                    host = None if identity.on_phone(app) else "app.example.org"
                    _, clients = identity.app_records(app, host, {c: {"keys": [key(chr(65 + n))]} for n, c in enumerate(identity.with_keys(app))})
                    self.assertEqual([c for c, record in clients.items() if identity.is_closed(record)], [web], "its server and its programs are no people")

    def test_people_keep_it_and_somebody_new_does_not_have_it(self):
        engine = Engine("alex", "casey", notify_android={"pkce.code.challenge.method": "S256"})
        said = self.do(engine, "restrict", yes=False)
        self.assertIn("2 people have an account now and would keep it", said)
        self.assertIn("Nothing has changed", said)
        self.assertEqual(engine.steps, [])
        self.assertIn("still open to everybody", self.do(engine, "disallow", name="casey"), "no promise that nothing keeps")
        self.assertIn("still open to everybody", self.do(engine, "allow", name="casey"))
        with unittest.mock.patch.multiple(identity, methods=lambda *_: ([], {}, 0), pause_of=lambda _: "/x/paused", first_password=lambda *_: 1):
            self.assertEqual(self.do(engine, "people", ids=False).count("GoreeCloud Notify: like everybody"), 2, "it says no, although they get in")

        self.assertIn("Done.", self.do(engine, "restrict"))
        self.assertEqual(engine.steps, ["restart", "give", "give", "record", "my account"], "nobody may lose it for a moment")
        self.assertEqual(engine.clients["notify-android"], {"pkce.code.challenge.method": "S256", **identity.ONLY_CHOSEN})
        engine.people.append("robin")
        self.assertEqual({who: held for (who, _), held in engine.held.items()}, {"alex": {identity.MAY_USE}, "casey": {identity.MAY_USE}})
        self.assertIn("Nothing to change", self.do(engine, "restrict"), "a second time would let robin in")
        self.assertNotIn(("robin", "notify-android"), engine.held)

        self.assertIn("nothing to administer", self.do(engine, "allow", name="robin", admin=True))
        self.assertIn("robin may use", self.do(engine, "allow", name="robin"))
        self.assertIn("may not use", self.do(engine, "disallow", name="casey"))
        self.assertEqual((engine.held["casey", "notify-android"], engine.out), (set(), ["casey"]))

    def test_an_end_is_set_moved_and_taken_away(self):
        engine, now = Engine("alex", goreecloud_drive={}), int(time.time())
        engine.roles["goreecloud-drive"], engine.more["alex"] = {"driveUser", "driveAdmin"}, {"locale": ["en"], identity.ENDS: ["ai-android 99 1"]}
        for days in (0, 731, -1):
            self.assertIn("from 1 to 730", self.do(engine, "allow", app="drive", name="alex", days=days))
        self.assertIn("without an end", self.do(engine, "allow", app="drive", name="alex", days=5, admin=True))
        self.assertEqual(engine.steps, [])
        self.assertIn("for 7 days from now", self.do(engine, "allow", app="drive", name="alex", days=7))
        self.assertEqual(engine.steps, ["end", "give"], "the end comes first")
        first, *both = engine.more["alex"][identity.ENDS]
        self.assertEqual((first, [one.split()[0] for one in both], engine.more["alex"]["locale"]), ("ai-android 99 1", ["goreecloud-drive", "drive-android"], ["en"]))
        self.assertTrue(all(0 <= int(one.split()[1]) - now - 7 * 86400 < 60 for one in both))
        self.assertIn("for 1 day from now", self.do(engine, "allow", app="drive", name="alex", days=1))
        self.assertIn("The end is gone", self.do(engine, "allow", app="drive", name="alex"))
        self.assertEqual(engine.more["alex"][identity.ENDS], ["ai-android 99 1"])
        self.assertIn("Nothing to change", self.do(engine, "allow", app="drive", name="alex"))
        # An installation that drops it must not pretend that there is an end.
        engine.forgets = True
        self.assertIn("the end was not kept", self.do(engine, "allow", app="drive", name="alex", days=7))
        self.assertEqual(identity.ends_of({"attributes": {identity.ENDS: ["a 5 1", "a 3 1", "b soon", "c", "d 9 1 let"]}}), {"a": 3, "b": 0, "c": 0, "d": 9})

    def test_only_an_administrator_may_write_an_end(self):
        class Engine(dict):
            def get(self, path):
                assert path == "/users/profile"
                return copy.deepcopy(self["profile"])

            def __call__(self, path, payload, method):
                assert (path, method) == (f"/{identity.SPACE}/users/profile", "PUT")
                self["profile"] = payload
        names = [{"name": "username", "permissions": {"view": ["admin", "user"], "edit": ["admin", "user"]}}, {"name": "email"}]
        engine = Engine(profile={"attributes": names, "groups": [{"name": "x"}]})
        self.assertEqual(identity.profile_differences(engine), [identity.ENDS])
        identity.put_profile(engine)
        self.assertEqual((engine["profile"]["attributes"][:2], engine["profile"]["groups"], identity.profile_differences(engine)), (names, [{"name": "x"}], []))
        self.assertEqual(engine["profile"]["attributes"][2]["permissions"], {"view": ["admin", "user"], "edit": ["admin"]})
        engine["profile"]["attributes"][2]["permissions"]["edit"].append("user")
        self.assertEqual(identity.profile_differences(engine), [identity.ENDS], "a person could give more time alone")
        identity.put_profile(engine)
        self.assertEqual((len(engine["profile"]["attributes"]), identity.profile_differences(engine)), (3, []))

    def test_the_way_back(self):
        engine = Engine("alex", notify_android=dict(identity.ONLY_CHOSEN, other="stays"))
        engine.roles["notify-android"], engine.held["alex", "notify-android"] = {identity.MAY_USE}, {identity.MAY_USE}
        self.assertIn("Who was chosen is forgotten", self.do(engine, "restrict", undo=True, yes=False))
        self.assertEqual(engine.steps, [])
        self.assertIn("open to everybody", self.do(engine, "restrict", undo=True))
        self.assertEqual((engine.clients["notify-android"], engine.roles["notify-android"], engine.held["alex", "notify-android"]), ({"other": "stays"}, set(), set()))
        self.assertIn("Nothing to change", self.do(engine, "restrict", undo=True))

    def test_a_half_finished_record_lets_nobody_in_and_can_be_finished(self):
        engine = Engine("alex", notify_android=dict(identity.ONLY_CHOSEN))
        self.assertIn("is not finished", self.do(engine, "allow", name="alex"))
        self.assertIn("is not finished", self.do(engine, "disallow", name="alex"))
        self.assertIn("Nobody gets into", self.do(engine, "restrict", yes=False))
        self.assertEqual(engine.steps, [])
        self.assertIn("Done.", self.do(engine, "restrict"))
        self.assertEqual((engine.roles["notify-android"], engine.held), ({identity.MAY_USE}, {}), "nobody had it, so nobody gets it")
        self.assertIn("alex may use", self.do(engine, "allow", name="alex"))
        self.assertIn("Nothing to change", self.do(engine, "restrict"))

    def test_an_upgrade_finds_several_apps_still_open(self):
        """My account shows the roles of apps. An app that is still open has none yet, and a half-finished one neither."""
        own, mark = identity.ACCOUNT, identity.ONLY_CHOSEN
        there = {own: {}, "account": {}, "ai-android": {}, "notify-android": dict(mark), "shield-web": dict(mark)}
        roles = {"account": identity.ACCOUNT_ROLES, "notify-android": [identity.MAY_USE]}
        held, sent = {}, []

        class Admin:
            def get(self, path):
                parts = path.strip("/").split("/")
                if path == "/clients":
                    return [{"id": name, "clientId": name, "attributes": attributes} for name, attributes in there.items()]
                if parts[2] == "roles":
                    return [{"name": role} for role in roles.get(parts[1], ())]
                return [{"name": role} for role in held.get(parts[4], ())]

            def __call__(self, path, payload=None, method=None, expected=None):
                sent.append((path.split("/")[-1], [role["name"] for role in payload]))
                held.setdefault(path.split("/")[-1], set()).update(role["name"] for role in payload)
        admin = Admin()
        with unittest.mock.patch.object(identity, "unlike", lambda *_: []):
            identity.put_own(admin, own, {})
        self.assertEqual(sorted(sent), [("account", sorted(identity.ACCOUNT_ROLES)), ("notify-android", [identity.MAY_USE])])
        _, wanted, has = identity.account_roles(admin, own)
        self.assertNotIn("ai-android", wanted, "check asks for restrict, not for this")
        self.assertNotEqual(wanted, has, "the half-finished one is still reported")

    def test_what_is_refused(self):
        engine = Engine("alex", notify_android={})
        self.assertIn("too old: it would let everybody in", self.do(engine, "restrict", knows=False))
        self.assertIn("decides itself", self.do(engine, "restrict", app="drive"))
        self.assertIn("decides itself", self.do(engine, "restrict", app="search"))
        self.assertIn("is not connected", self.do(engine, "restrict", app="ai"))
        self.assertIn("keeps its own list", self.do(engine, "allow", app="search", name="alex"))
        self.assertEqual(engine.steps, [])

    def test_a_changed_or_missing_mark_is_not_closed(self):
        for attributes in (None, {}, {"goreecloud.person-access": ""}, {"goreecloud.person-access": "explicit-v2"}):
            self.assertFalse(identity.is_closed({"attributes": attributes}), attributes)


# What else the records let a token say: whom it is for, the person's roles in the app itself, and which account it is.
KNOWN_MAPPERS = {"oidc-audience-mapper", "oidc-usermodel-client-role-mapper", "oidc-hardcoded-claim-mapper", "oidc-usersessionmodel-note-mapper", "oidc-sub-mapper"}


class Apps(unittest.TestCase):
    def setUp(self):
        self.apps = identity.approved_apps()

    def live(self, name):
        app = self.apps[name]
        host = None if identity.only_programs(app) or identity.on_phone(app) or identity.outside(app) else "app.example.org"
        return Live(*identity.app_records(app, host, {c: {"keys": [key(chr(65 + n))]} for n, c in enumerate(identity.with_keys(app))}), app.get("roles"))

    def test_every_app_in_the_list_can_be_built(self):
        for name, app in self.apps.items():
            self.assertTrue(app["title"] and app["may"] and app["about"])
            if not identity.only_programs(app) and not identity.outside(app):
                self.assertTrue((identity.SOURCE / f"entrance/page/icons/{name}.svg").is_file(), "My account shows this app's icon")
            self.assertEqual(identity.app_state(self.live(name), name), (None if identity.only_programs(app) or identity.on_phone(app) or identity.outside(app) else "app.example.org", []))
            for scope in app["scopes"]:
                self.assertTrue(any(how.get("service") == scope.split(".")[0] for other in self.apps.values() for how in other["clients"].values()) or (identity.outside(app) and scope in app["permissions"]), scope)

    def test_people_are_told_exactly_what_an_app_learns(self):
        """My account says it in the person's words. This compares it with the records that Identity gets."""
        names = {"preferred_username": "username", "email": "email", "name": "name"}
        for name, app in self.apps.items():
            if identity.only_programs(app):
                self.assertNotIn("can", app, "nobody signs in to it")
                continue
            told = set()
            for client in self.live(name).answers["/clients"]:
                if client["clientId"] in identity.program_parts(app):
                    continue
                scopes = {*client.get("defaultClientScopes", ()), *client.get("optionalClientScopes", ())}
                self.assertFalse(scopes & {"profile", "email", "address", "phone"}, client["clientId"])
                for mapper in client.get("protocolMappers", ()):
                    if mapper["protocolMapper"] == "oidc-full-name-mapper":
                        told.add("name")
                    elif mapper["protocolMapper"] in ("oidc-usermodel-attribute-mapper", "oidc-usermodel-property-mapper"):
                        told.add(names[mapper["config"]["claim.name"]])
                    elif mapper["protocolMapper"] == "oidc-amr-mapper":
                        self.assertIn("See how you signed in", [what for what, _ in app["can"]], name)
                    else:
                        self.assertIn(mapper["protocolMapper"], KNOWN_MAPPERS, name)
            self.assertEqual(set(identity.learns(app)), told, name)
            # The owner was told the same.
            words = " ".join(app["may"])
            for what, word in (("name", "the person's name"), ("username", "account name"), ("email", "email address")):
                self.assertEqual(what in told, word in words, (name, what))
            self.assertTrue(all(len(one) == 2 and one[0] and not one[0].endswith(".") for one in app["can"]), name)
            self.assertEqual("roles" in app, bool(app.get("after")), "only an app that the owner gives can be given up")

    def test_an_upgrade_corrects_a_name_and_nothing_else(self):
        """Programs got names of their own after they had been connected on older installations."""
        app = self.apps["drive"]
        keys = {client: {"keys": [key(chr(65 + n))]} for n, client in enumerate(identity.with_keys(app))}
        live = Live(*identity.app_records(app, "app.example.org", keys), app["roles"])
        for entry in live.answers["/clients"]:
            if entry["clientId"] in identity.program_parts(app):
                entry["name"] = app["title"]
        before, sent = live.get("/clients"), []

        class Admin:
            get = staticmethod(live.get)

            def __call__(self, path, payload=None, method=None, expected=None):
                sent.append((method, path.split("/")[-1]))
                live.answers["/clients"] = [payload if c["id"] == payload["id"] else c for c in live.answers["/clients"]]
        with unittest.mock.patch.object(identity, "approved_apps", lambda: {"drive": app}), unittest.mock.patch.object(identity, "tells_where", lambda _: []):
            self.assertEqual(identity.app_state(live, "drive")[1], ["drive-programs: name", "drive-home-server: name"])
            self.assertEqual(identity.correct_names(Admin()), ["drive-programs", "drive-home-server"])
            self.assertEqual((sent, identity.app_state(live, "drive")[1]), ([("PUT", "drive-programs"), ("PUT", "drive-home-server")], []))
            self.assertEqual([{**c, "name": ""} for c in live.get("/clients")], [{**c, "name": ""} for c in before])
            self.assertEqual(identity.correct_names(Admin()), [])
            # Something else that is wrong is not touched: a person has to look.
            live.answers["/clients"][-1].update(name="Another", publicClient=True)
            self.assertEqual(identity.correct_names(Admin()), [])

    def test_dav_gets_one_short_sign_in(self):
        live = self.live("dav")
        phone = next(c for c in live.answers["/clients"] if c["clientId"] == "dav-connect-android")
        self.assertEqual((phone["redirectUris"], phone["optionalClientScopes"]), (["com.goreecloud.dav.connect:/signed-in"], ["dav.devices.manage"]))
        self.assertTrue(phone["publicClient"])
        phone["optionalClientScopes"].append("offline_access")
        self.assertEqual(identity.app_state(live, "dav"), (None, ["dav-connect-android: optionalClientScopes"]))

    def test_dav_admin_has_a_key_and_calls_only_dav(self):
        app, keys = self.apps["dav-admin"], {"dav-admin": {"keys": [key("A")]}}
        self.assertEqual({name: identity.other_services(other) for name, other in self.apps.items() if identity.other_services(other)}, {"dav-admin": ["dav-api"], "contacts": ["dav-api"]})
        scopes, clients = identity.app_records(app, "dav.example.org", keys)
        page = clients["dav-admin"]
        self.assertEqual((page["redirectUris"], page["optionalClientScopes"], page["publicClient"], page["clientAuthenticatorType"]),
                         (["https://dav.example.org/.goreecloud/app/signed-in"], ["dav.server.manage"], False, "client-jwt"))
        self.assertEqual(scopes["dav.server.manage"]["protocolMappers"][0]["config"]["included.client.audience"], "dav-api")
        for mapper in page["protocolMappers"]:
            if mapper["name"] in ("email-address", "full-name"):
                self.assertEqual((mapper["config"]["id.token.claim"], mapper["config"]["access.token.claim"]), ("true", "false"), "DAV's server learns neither from the token")
        self.assertEqual(len(page["protocolMappers"]), 4)
        for change in ({"redirectUris": ["https://dav.example.org/.goreecloud/app/signed-in", "https://other.example/x"]}, {"optionalClientScopes": ["dav.server.manage", "dav.devices.manage"]}, {"publicClient": True}, {"clientAuthenticatorType": "client-secret"}):
            live = Live(scopes, {"dav-admin": {**page, **change}})
            with self.subTest(change):
                self.assertTrue(identity.app_state(live, "dav-admin")[1])

    def test_contacts_has_a_key_and_learns_only_which_account_it_is(self):
        app, keys = self.apps["contacts"], {"contacts-web": {"keys": [key("A")]}}
        scopes, clients = identity.app_records(app, "contacts.example.org", keys)
        page = clients["contacts-web"]
        self.assertEqual((page["redirectUris"], page["optionalClientScopes"], page["publicClient"], page["clientAuthenticatorType"]),
                         (["https://contacts.example.org/sign-in/dav/callback"], ["dav.devices.manage"], False, "client-jwt"))
        self.assertEqual(len(page["protocolMappers"]), 1, "neither the account name nor the person's name or email address")
        # The same permission as DAV Connect, letter for letter. Otherwise connecting the second app would be refused.
        self.assertEqual(scopes, identity.app_records(self.apps["dav"], None, {"dav-api": {"keys": [key("B")]}})[0])
        self.assertEqual(identity.app_state(Live(scopes, clients), "contacts"), ("contacts.example.org", []))
        for change in ({"redirectUris": ["https://contacts.example.org/*"]}, {"optionalClientScopes": ["dav.devices.manage", "dav.server.manage"]}, {"publicClient": True}, {"clientAuthenticatorType": "client-secret"}):
            with self.subTest(change):
                self.assertTrue(identity.app_state(Live(scopes, {"contacts-web": {**page, **change}}), "contacts")[1])
        for host in (None, "localhost:8787", "contacts.example.org:443", "https://contacts.example.org"):
            with self.subTest(host), self.assertRaises(ValueError):
                identity.app_records(app, host, keys)

    def test_work_has_a_key_and_learns_only_which_account_it_is(self):
        keys = {"work-web": {"keys": [key("A")]}}
        scopes, clients = identity.app_records(self.apps["work"], "work.example.org", keys)
        page = clients["work-web"]
        self.assertEqual((scopes, page["redirectUris"], page["attributes"]["post.logout.redirect.uris"], page["optionalClientScopes"]), ({}, ["https://work.example.org/session/callback/"], "https://work.example.org/sign-in/", []))
        self.assertEqual((page["publicClient"], page["clientAuthenticatorType"], page["serviceAccountsEnabled"]), (False, "client-jwt", False))
        self.assertEqual([mapper["name"] for mapper in page["protocolMappers"]], ["client-id"], "neither the account name nor the person's name or email address")
        self.assertTrue(identity.is_closed(page), "Identity turns away everybody whom the owner did not choose")
        for change in ({"redirectUris": ["https://work.example.org/*"]}, {"publicClient": True}, {"clientAuthenticatorType": "client-secret"}, {"attributes": {**page["attributes"], **dict.fromkeys(identity.ONLY_CHOSEN, "")}}):
            with self.subTest(change):
                self.assertTrue(identity.app_state(Live(scopes, {"work-web": {**page, **change}}, self.apps["work"]["roles"]), "work")[1])

    def test_a_borrowed_permission_stays_when_its_borrower_goes(self):
        self.assertEqual({name: found for name in self.apps if (found := identity.borrowed(name))}, {"contacts": {"dav.devices.manage"}})
        dav = identity.app_records(self.apps["dav"], None, {"dav-api": {"keys": [key("B")]}})
        contacts = identity.app_records(self.apps["contacts"], "contacts.example.org", {"contacts-web": {"keys": [key("A")]}})

        def leave(app, *present):
            live, gone = Live(dav[0], {name: record for records in present for name, record in records[1].items()}), []

            class Admin:
                get = staticmethod(live.get)

                def __call__(self, path, method="GET", **_):
                    gone.append((method, path.rsplit("/", 2)[-2:]))

            full = unittest.mock.MagicMock()
            full.return_value.__enter__.return_value = Admin()
            with unittest.mock.patch.object(identity, "operator", lambda: live), unittest.mock.patch.object(identity, "full_access", full), \
                    unittest.mock.patch.object(identity, "show_apps"), unittest.mock.patch("builtins.print"):
                identity.disconnect(identity.argparse.Namespace(app=app, program=None, yes=True))
            return gone

        self.assertEqual(leave("contacts", dav, contacts), [("DELETE", ["clients", "contacts-web"])])
        with self.assertRaises(SystemExit) as refused:
            leave("dav", dav, contacts)
        self.assertIn("contacts-web", str(refused.exception.code))
        self.assertEqual(leave("dav", dav), [("DELETE", ["clients", "dav-api"]), ("DELETE", ["clients", "dav-connect-android"]), ("DELETE", ["client-scopes", "dav.devices.manage"])])

    def test_an_app_may_be_on_another_port(self):
        app, keys = self.apps["dav-admin"], {"dav-admin": {"keys": [key("A")]}}
        records = identity.app_records(app, "dav.example.org:8443", keys)
        self.assertEqual(records[1]["dav-admin"]["redirectUris"], ["https://dav.example.org:8443/.goreecloud/app/signed-in"])
        self.assertEqual(identity.app_state(Live(*records), "dav-admin"), ("dav.example.org:8443", []))
        for host in ("dav.example.org:443", "dav.example.org:80", "dav.example.org:0443", "dav.example.org:65536", "dav.example.org:99999", "dav.example.org:", "dav.example.org:x", "dav.example.org:8443:8443", "dav.example.org:8443/", "127.0.0.1:8443", "dav:8443", ":8443"):
            with self.subTest(host), self.assertRaises(ValueError):
                identity.app_records(app, host, keys)

    def test_the_assistant_gets_its_two_rights_and_one_phone_app(self):
        live = self.live("ai")
        phone = next(c for c in live.answers["/clients"] if c["clientId"] == "ai-android")
        self.assertEqual((phone["redirectUris"], phone["optionalClientScopes"]),
                         (["com.goreecloud.ai.preview.connected:/signed-in"], ["ai.data.read", "ai.data.write", "offline_access"]))
        self.assertTrue(phone["publicClient"])
        phone["optionalClientScopes"].append("notify.inbox.read")
        self.assertEqual(identity.app_state(live, "ai"), (None, ["ai-android: optionalClientScopes"]))

    def test_the_assistant_reaches_mesh_with_a_sign_in_of_its_own_that_only_reads(self):
        live = self.live("aimesh")
        phone = next(c for c in live.answers["/clients"] if c["clientId"] == "aimesh-android")
        self.assertEqual((phone["redirectUris"], phone["optionalClientScopes"], phone["publicClient"]),
                         (["com.goreecloud.ai.preview.connected:/signed-in"], ["aimesh.tools.read", "offline_access"], True))
        # Neither of the two sign-ins of the assistant can ask for what the other one may do.
        every = identity.approved_apps()
        self.assertFalse(set(every["ai"]["scopes"]) & set(every["aimesh"]["scopes"]))
        self.assertFalse(set(every["ai"]["clients"]) & set(every["aimesh"]["clients"]))
        self.assertFalse([scope for scope in every["aimesh"]["scopes"] if not scope.endswith(".read")])

    def test_apps_do_not_share_names(self):
        # A borrowed permission is the one of the app that brings it, and counts there.
        names = [n for name, app in self.apps.items() for n in (*app["clients"], *(s for s in app["scopes"] if s not in identity.borrowed(name)))]
        self.assertEqual(len(names), len(set(names)))
        self.assertFalse(set(names) & {identity.PAGE, identity.ACCOUNT, identity.OPERATOR, *identity.UNUSED_CLIENTS, "account", "broker", "realm-management"})

    def test_the_sign_in_page_knows_every_app_that_can_open(self):
        lines = [line for line in identity.theme_apps().splitlines() if line]
        for name, app in identity.approved_apps().items():
            for client, how in app["clients"].items():
                opens = how["kind"] in ("web", "browser", "phone", "gate", "phone part")
                self.assertEqual(f"app.{client}=/account/icons/{name}.svg {app['title'].removeprefix('GoreeCloud ')}" in lines, opens, client)
                self.assertTrue(not opens or (identity.SOURCE / f"entrance/page/icons/{name}.svg").is_file(), name)
        self.assertIn("app.identity-admin=admin.svg Identity Admin", lines)
        # My account and the app on the phone greet people themselves, with their own picture.
        self.assertFalse({f"app.{identity.ACCOUNT}", f"app.{identity.PHONE}", f"app.{identity.PAGE}"} & {line.split("=")[0] for line in lines})

    def test_a_changed_sign_in_page_gets_a_new_address(self):
        with tempfile.TemporaryDirectory() as folder:
            style = Path(folder) / "style.css"
            style.write_text("a")
            before = identity.fresh(Path(folder))
            self.assertEqual(before, identity.fresh(Path(folder)))
            style.write_text("b")
            self.assertNotEqual(before, identity.fresh(Path(folder)))

    def test_the_admin_app_keeps_its_page_names(self):
        """It also loads the styles of My account. Once, the round frame of a photo lay over all of its pages."""
        folder = Path(identity.__file__).parent / "entrance"
        names = set(re.findall(r'root[.]className = "(\w+)', (folder / "admin/admin.js").read_text()))
        self.assertEqual({"frame", "sheet"}, names)
        shared = (folder / "page/app.css").read_text()
        self.assertEqual([], [name for name in names if re.search(rf"[.]{name}\b", shared)])

    def test_not_connected(self):
        self.assertIsNone(identity.app_state(Live({}, {}), "goreeshield"))

    def test_every_change_is_noticed(self):
        def client(**new):
            return lambda live: live.answers["/clients"][1].update(new)

        def attribute(**new):
            return lambda live: live.answers["/clients"][1]["attributes"].update({n.replace("_", "."): v for n, v in new.items()})

        changes = {
            "another address": client(redirectUris=["https://app.example.org/callback", "https://other.example/callback"]),
            "a wildcard": client(redirectUris=["https://app.example.org/*"]),
            "switched off": client(enabled=False), "a public client": client(publicClient=True), "a password in the app": client(directAccessGrantsEnabled=True),
            "an account of its own": client(serviceAccountsEnabled=True), "every right": client(fullScopeAllowed=True),
            "more permissions": client(optionalClientScopes=["shield.choices.read", "shield.choices.write", "other.data.read"]),
            "permissions without asking": client(defaultClientScopes=["basic", "email"]), "another way to sign in": client(authenticationFlowBindingOverrides={"browser": "x"}),
            "a shared secret": client(clientAuthenticatorType="client-secret"), "no mappers": client(protocolMappers=[]),
            "a device code": attribute(oauth2_device_authorization_grant_enabled="true"), "no proof key": attribute(pkce_code_challenge_method=""),
            "a longer token": attribute(access_token_lifespan="86400"), "keys from an address": attribute(use_jwks_url="true"),
            "a scope for another service": lambda live: live.answers["/client-scopes"][0]["protocolMappers"][0]["config"].update({"included.client.audience": "other-api"}),
            "a missing scope": lambda live: live.answers["/client-scopes"].pop(), "a missing client": lambda live: live.answers["/clients"].pop(0),
        }
        for name, change in changes.items():
            live = self.live("goreeshield")
            change(live)
            with self.subTest(name):
                self.assertTrue(identity.app_state(live, "goreeshield")[1])

    def test_a_sender_may_only_send(self):
        identity.library()
        from service_access import build_service_client
        app = self.apps["notify"]

        def live(**new):
            record = {**build_service_client("a-server", [app["senders"]]), "id": "x", "enabled": True, "name": "A server", "defaultClientScopes": ["service_account", "basic"]}
            record["attributes"].update({"realm_client": "false", "backchannel.logout.session.required": "true", "client.secret.creation.time": "1"})
            return {**record, **new}

        self.assertTrue(identity.is_sender(app, live()))
        self.assertTrue(identity.is_sender(app, live(enabled=False)))
        for name, new in {"reads too": {"optionalClientScopes": ["notify.events.publish", "notify.inbox.read"]}, "another permission": {"optionalClientScopes": ["shield.choices.read"]},
                          "people sign in": {"standardFlowEnabled": True, "redirectUris": ["https://app.example.org/x"]}, "every right": {"fullScopeAllowed": True},
                          "administration": {"defaultClientScopes": ["basic", "roles", "kc-admin-api"]}, "no secret": {"publicClient": True}, "a password in the app": {"directAccessGrantsEnabled": True},
                          "a longer token": {"attributes": {**live()["attributes"], "access.token.lifespan": "86400"}}, "broken keys": {"attributes": {**live()["attributes"], "jwks.string": "{"}},
                          "more in the token": {"protocolMappers": [{"name": "x", "protocolMapper": "y", "config": {"a": "b"}}]}}.items():
            with self.subTest(name):
                self.assertFalse(identity.is_sender(app, live(**new)))

    def test_an_app_that_only_programs_use(self):
        app = self.apps["database"]
        good = {client: {"keys": [key("A")]} for client in app["clients"]}
        self.assertEqual(identity.with_keys(app), ["database-api", "database-check"])

        def program(live):
            return next(c for c in live.answers["/clients"] if c["clientId"] == "database-check")

        def client(**new):
            return lambda live: program(live).update(new)

        # The engine adds a scope of its own for a program that signs in as itself.
        live = self.live("database")
        program(live)["defaultClientScopes"].append("service_account")
        self.assertEqual(identity.app_state(live, "database"), (None, []))
        self.assertEqual(identity.connected_apps(live), {}, "My account and the admin app do not offer it to people")

        for name, change in {
            "people sign in": client(standardFlowEnabled=True, redirectUris=["https://app.example.org/x"]), "a password in the app": client(directAccessGrantsEnabled=True),
            "a public client": client(publicClient=True), "a shared secret": client(clientAuthenticatorType="client-secret"), "every right": client(fullScopeAllowed=True), "switched off": client(enabled=False),
            "another permission": client(optionalClientScopes=[*app["scopes"], "databaseadmin.projects.write"]), "administration": client(defaultClientScopes=["basic", "service_account", "kc-admin-api"]),
            "a longer token": lambda live: program(live)["attributes"].update({"access.token.lifespan": "86400"}), "more in the token": client(protocolMappers=[{"name": "x", "protocolMapper": "y", "config": {"a": "b"}}]),
            "the API gets tokens of its own": lambda live: live.answers["/clients"][0].update(serviceAccountsEnabled=True),
            "a scope for another service": lambda live: live.answers["/client-scopes"][0]["protocolMappers"][0]["config"].update({"included.client.audience": "other-api"}),
            "a missing scope": lambda live: live.answers["/client-scopes"].pop(), "a missing program": lambda live: live.answers["/clients"].remove(program(live)),
        }.items():
            live = self.live("database")
            change(live)
            with self.subTest(name):
                self.assertTrue(identity.app_state(live, "database")[1])

        for host, keys in (("app.example.org", good), (None, {**good, "database-check": None}), (None, {**good, "database-api": {"keys": []}}), (None, {**good, "database-check": {"keys": [{**key("A"), "d": "x"}]}})):
            with self.subTest(str(keys)[-60:]), self.assertRaises(ValueError):
                identity.app_records(app, host, keys)
        with self.assertRaises(ValueError):
            identity.app_records({**app, "clients": {"another-name": app["clients"]["database-api"]}}, None, {"another-name": {"keys": [key("A")]}})
        for name, other in self.apps.items():
            self.assertEqual(identity.only_programs(other), name == "database", name)

    def test_an_app_behind_the_gate(self):
        def client(**new):
            return lambda record: record.update(new)

        def attribute(name, value):
            return lambda record: record["attributes"].update({name: value})

        _, clients = identity.app_records(self.apps["search"], "app.example.org", {"search-web": {"keys": [key("A")]}})
        record = clients["search-web"]
        self.assertEqual((record["defaultClientScopes"], record["optionalClientScopes"], record["publicClient"]), (["basic"], [], False))
        self.assertEqual([m["name"] for m in record["protocolMappers"]], ["client-id"])
        for name, change in {
            "another address": client(redirectUris=["https://other.example/sign-in/callback"]), "a public client": client(publicClient=True), "the name and email address": client(defaultClientScopes=["basic", "profile"]),
            "sessions that never end": client(optionalClientScopes=["offline_access"]), "a shared secret": client(clientAuthenticatorType="client-secret"), "every right": client(fullScopeAllowed=True),
            "another page after signing out": attribute("post.logout.redirect.uris", "https://other.example/"), "a longer token": attribute("access.token.lifespan", "86400"), "no proof key": attribute("pkce.code.challenge.method", ""),
        }.items():
            live = self.live("search")
            change(live.answers["/clients"][0])
            with self.subTest(name):
                self.assertTrue(identity.app_state(live, "search")[1])
        for host, keys in ((None, {"search-web": {"keys": [key("A")]}}), ("app.example.org", {"search-web": None}), ("app.example.org", {"search-web": {"keys": []}})):
            with self.subTest(keys), self.assertRaises(ValueError):
                identity.app_records(self.apps["search"], host, keys)

    def test_an_outside_assistant(self):
        def client(**new):
            return lambda live: live.answers["/clients"][0].update(new)

        def attribute(name, value):
            return lambda live: live.answers["/clients"][0]["attributes"].update({name: value})

        def mapper(name, **new):
            return lambda live: next(m for m in live.answers["/clients"][0]["protocolMappers"] if m["name"] == name)["config"].update({n.replace("_", "."): v for n, v in new.items()})

        app = self.apps["mesh"]
        self.assertEqual((identity.with_keys(app), identity.on_phone(app)), ([], None))
        self.assertIn("in Claude, at https://claude.ai/", identity.place(app, None))
        with unittest.mock.patch.object(identity, "approved_apps", lambda: {"mesh": app}):
            self.assertEqual(identity.connected_apps(self.live("mesh")), {}, "My account cannot show it: it has no page and no icon")
        changes = {
            "another address": client(redirectUris=[identity.outside(app), "https://other.example/callback"]), "no approval": client(consentRequired=False),
            "a public client": client(publicClient=True), "every right": client(fullScopeAllowed=True), "a password in the app": client(directAccessGrantsEnabled=True),
            "the name and email address": client(defaultClientScopes=["basic", "offline_access", "profile"]), "a permission more": client(optionalClientScopes=["mesh.read", "mesh.act", "notify.inbox.read"]),
            "signed in for longer": attribute("client.offline.session.max.lifespan", "31536000"), "signed in without an end": attribute("client.offline.session.max.lifespan", ""),
            "no proof key": attribute("pkce.code.challenge.method", ""), "other words on the page": attribute("approval.stays", "one day"),
            "a token for another service": mapper("own-audience", included_client_audience="notify-api"), "no second factor in the token": mapper("sign-in-methods", access_token_claim="false"),
            "a hidden permission": lambda live: live.answers["/client-scopes"][1]["attributes"].update({"display.on.consent.screen": "false"}),
            "other words for a permission": lambda live: live.answers["/client-scopes"][1]["attributes"].update({"consent.screen.text": "Look things up|x"}),
        }
        for name, change in changes.items():
            live = self.live("mesh")
            change(live)
            with self.subTest(name):
                self.assertTrue(identity.app_state(live, "mesh")[1])
        with self.assertRaises(ValueError):
            identity.app_records(app, "app.example.org", {})

    def test_an_outside_assistant_has_only_its_named_permissions(self):
        mesh = self.apps["mesh"]
        self.assertEqual(identity.other_services(mesh), [])
        self.assertEqual(identity.other_services(self.apps["dav-admin"]), ["dav-api"])
        # Adding an unrelated API scope cannot be treated as a client-local permission.
        with self.assertRaises(ValueError):
            identity.app_records({**mesh, "scopes": [*mesh["scopes"], "dav.server.manage"]}, None, {})
        with self.assertRaises(ValueError):
            identity.app_records({**mesh, "permissions": {}}, None, {})
        dav = self.apps["dav"]
        with self.assertRaises(ValueError):
            identity.app_records({**dav, "permissions": {"dav.devices.manage": ["Manage", "Devices"]}}, None,
                                 {"dav-api": {"keys": [key("A")]}})

    def test_an_app_on_a_phone(self):
        for name, new in {"another app": {"redirectUris": ["com.goreecloud.notify:/signed-in", "com.example.other:/signed-in"]}, "a web address": {"redirectUris": ["https://app.example.org/signed-in"]},
                          "more permissions": {"optionalClientScopes": [*self.apps["notify"]["scopes"], "offline_access"]}, "a page may ask": {"webOrigins": ["https://app.example.org"]}}.items():
            live = self.live("notify")
            next(c for c in live.answers["/clients"] if c["clientId"] == "notify-android").update(new)
            with self.subTest(name):
                self.assertTrue(identity.app_state(live, "notify")[1])
        with self.assertRaises(ValueError):
            identity.app_records(self.apps["notify"], "app.example.org", {"notify-api": {"keys": [key("A")]}})
        with self.assertRaises(ValueError):
            identity.app_records(self.apps["drive"], None, {})

    def test_every_change_to_an_app_in_the_browser_is_noticed(self):
        def client(**new):
            return lambda live: live.answers["/clients"][0].update(new)

        def mapper(name, **new):
            return lambda live: next(m for m in live.answers["/clients"][0]["protocolMappers"] if m["name"] == name)["config"].update({n.replace("_", "."): v for n, v in new.items()})

        changes = {
            "another page may ask": client(webOrigins=["https://app.example.org", "https://other.example"]), "any page may ask": client(webOrigins=["*"]),
            "another address": client(redirectUris=["https://other.example/explorer.html"]), "more about the person": client(defaultClientScopes=["basic", "profile"]),
            "sessions that never end": client(optionalClientScopes=["offline_access"]), "every right": client(fullScopeAllowed=True),
            "a token for another service": mapper("own-audience", included_client_audience="notify-api"),
            "the email address in the token": mapper("email-address", access_token_claim="true"),
            "roles from another app": lambda live: next(m for m in live.answers["/clients"][0]["protocolMappers"] if m["name"] == "own-roles")["config"].update({"usermodel.clientRoleMapping.clientId": "realm-management"}),
            "another role": lambda live: live.answers["/clients/goreecloud-drive/roles"].append({"name": "driveSpaceAdmin"}),
            "a missing role": lambda live: live.answers["/clients/goreecloud-drive/roles"].pop(),
        }
        for name, change in changes.items():
            live = self.live("drive")
            change(live)
            with self.subTest(name):
                self.assertTrue(identity.app_state(live, "drive")[1])

    def test_the_phone_part_of_an_app(self):
        def client(**new):
            return lambda live: live.answers["/clients"][1].update(new)

        def shown(**roles):
            return lambda live: live.answers.update({"/clients/drive-android/scope-mappings": {"clientMappings": {n.replace("_", "-"): {"mappings": [{"name": r} for r in names]} for n, names in roles.items()}}})

        both = ["driveUser", "driveAdmin"]
        live = self.live("drive")
        self.assertEqual([c["clientId"] for c in live.answers["/clients"]], ["goreecloud-drive", "drive-android", "drive-programs", "drive-home-server"])
        shown(goreecloud_drive=both)(live)
        self.assertEqual(identity.app_state(live, "drive"), ("app.example.org", []))
        changes = {
            "another app": client(redirectUris=["com.goreecloud.drive:/signed-in", "com.example.other:/signed-in"]), "a web address": client(redirectUris=["https://app.example.org/signed-in"]),
            "a page may ask": client(webOrigins=["https://app.example.org"]), "more permissions": client(optionalClientScopes=["offline_access", "notify.inbox.read"]),
            "every right": client(fullScopeAllowed=True), "a password in the app": client(directAccessGrantsEnabled=True),
            "a token for another service": lambda live: next(m for m in live.answers["/clients"][1]["protocolMappers"] if m["name"] == "own-audience")["config"].update({"included.client.audience": "notify-api"}),
            "a role less": shown(goreecloud_drive=["driveUser"]), "roles of another client": shown(goreecloud_drive=both, realm_management=["realm-admin"]), "no roles": shown(),
            "a missing phone part": lambda live: live.answers["/clients"].pop(1),
        }
        for name, change in changes.items():
            live = self.live("drive")
            change(live)
            with self.subTest(name):
                self.assertTrue(identity.app_state(live, "drive")[1])

    def test_a_program_that_uses_an_app_of_people(self):
        app, own = self.apps["drive"], "/users/account-of-drive-programs/role-mappings"
        self.assertEqual((identity.phone_parts(app), identity.program_parts(app), identity.with_keys(app)), (["drive-android"], ["drive-programs", "drive-home-server"], ["drive-programs", "drive-home-server"]))

        def client(**new):
            return lambda live: live.answers["/clients"][2].update(new)

        def mapper(name, **new):
            return lambda live: next(m for m in live.answers["/clients"][2]["protocolMappers"] if m["name"] == name)["config"].update({n.replace("_", "."): v for n, v in new.items()})

        def holds(**roles):
            return lambda live: live.answers.update({own: {"clientMappings": {n.replace("_", "-"): {"mappings": [{"name": r} for r in names]} for n, names in roles.items()}}})

        live = self.live("drive")
        client(defaultClientScopes=["basic", "service_account"])(live)
        self.assertEqual(identity.app_state(live, "drive"), ("app.example.org", []))
        # Both are optional, each alone, and people are not offered them.
        live.answers["/clients"].pop(2)
        self.assertEqual(identity.app_state(live, "drive"), ("app.example.org", []))
        live.answers["/clients"].pop(2)
        self.assertEqual(identity.app_state(live, "drive"), ("app.example.org", []))
        self.assertEqual(list(identity.without_programs(app)["clients"]), ["goreecloud-drive", "drive-android"])
        for name, change in {
            "people sign in": client(standardFlowEnabled=True, redirectUris=["https://app.example.org/x"]), "a public client": client(publicClient=True), "a shared secret": client(clientAuthenticatorType="client-secret"),
            "every right": client(fullScopeAllowed=True), "administration": client(defaultClientScopes=["basic", "kc-admin-api"]), "sessions that never end": client(optionalClientScopes=["offline_access"]),
            "a longer token": lambda live: live.answers["/clients"][2]["attributes"].update({"access.token.lifespan": "86400"}), "a token for another service": mapper("own-audience", included_client_audience="notify-api"),
            "another name": mapper("program-name", claim_value="Alex"), "administers the app": holds(goreecloud_drive=["driveUser", "driveAdmin"]), "administers only": holds(goreecloud_drive=["driveAdmin"]),
            "a role in another app": holds(goreecloud_drive=["driveUser"], realm_management=["realm-admin"]), "no role": holds(),
            "shows roles of another client": lambda live: live.answers["/clients/drive-programs/scope-mappings"]["clientMappings"].update({"realm-management": {"mappings": [{"name": "realm-admin"}]}}),
        }.items():
            live = self.live("drive")
            change(live)
            with self.subTest(name):
                self.assertTrue(identity.app_state(live, "drive")[1])
        live = self.live("drive")
        live.answers["/client-scopes"].append({"name": "service_account", "id": "s", "protocolMappers": [{"id": n, "config": {"claim.name": n}} for n in ("client_id", "clientAddress")]})
        self.assertEqual(identity.app_state(live, "drive")[1], [f"{program}: its token tells the address of this machine" for program in ("drive-programs", "drive-home-server")])
        # An account of a phone app or a page never signs in as a program does.
        live = self.live("drive")
        live.answers["/clients"][1]["defaultClientScopes"].append("service_account")
        self.assertTrue(identity.app_state(live, "drive")[1])
        for keys in ({"drive-programs": None}, {"drive-programs": {"keys": []}}, {"drive-programs": {"keys": [{**key("A"), "d": "x"}]}}):
            with self.subTest(str(keys)[-40:]), self.assertRaises(ValueError):
                identity.app_records(app, "app.example.org", {"drive-home-server": {"keys": [key("B")]}, **keys})
        for new in ({"name": "alex"}, {"name": "Alex <b>"}, {"of": "drive-programs"}, {"of": "x y"}):
            with self.subTest(new), self.assertRaises(ValueError):
                identity.app_records({**app, "clients": {**app["clients"], "drive-programs": {**app["clients"]["drive-programs"], **new}}}, "app.example.org", {name: {"keys": [key("A")]} for name in ("drive-programs", "drive-home-server")})

    def test_only_public_keys_and_full_host_names(self):
        app = self.apps["goreeshield"]
        good = {"shield-api": {"keys": [key("A")]}, "shield-web": {"keys": [key("B")]}}
        identity.app_records(app, "app.example.org", good)
        for host in ("app", "app.example.org/x", "*.example.org", "App.example.org", "user@app.example.org", "127.0.0.1:80", ""):
            with self.subTest(host), self.assertRaises(ValueError):
                identity.app_records(app, host, good)
        for keys in (None, {}, {"keys": []}, {"keys": [{**key("B"), "d": "x"}]}, {"keys": [key("B")] * 2}, {"keys": [{**key("B"), "kid": "x"}]}):
            with self.subTest(str(keys)[:40]), self.assertRaises(ValueError):
                identity.app_records(app, "app.example.org", {**good, "shield-web": keys})


class FirstPasswords(unittest.TestCase):
    """Only a first password that nobody has used may end."""

    DAY = 86400

    def admin(self):
        now, calls = time.time(), []
        people = {"new": (["UPDATE_PASSWORD", "x"], now - 2.9 * self.DAY), "late": (["UPDATE_PASSWORD"], now - 3.1 * self.DAY), "no-time": (["UPDATE_PASSWORD"], None),
                  "ended": (["UPDATE_PASSWORD"], False), "passkey-next": (["webauthn-register-passwordless"], now - 90 * self.DAY), "settled": ([], now - 900 * self.DAY)}

        class Admin:
            def get(self, path):
                return [{"id": n, "username": n, "requiredActions": steps} for n, (steps, _) in people.items()] if "first=0&" in path else []

            def __call__(self, path, method="GET", expected=(200,)):
                calls.append((method, path))
                made = people[path.split("/")[3]][1]
                return json.dumps([{"id": "p", "type": "password", **({"createdDate": int(made * 1000)} if made else {})}] if made is not False else [])

        return Admin(), calls

    def run_with(self, days=identity.FIRST_PASSWORD_DAYS):
        admin, calls = self.admin()
        with tempfile.TemporaryDirectory() as folder, unittest.mock.patch.object(identity, "state", lambda *part: Path(folder, *part)):
            Path(folder, "handover").mkdir()
            for name in ("late", "new"):
                Path(folder, "handover", name + ".txt").touch()
            ended = identity.end_first_passwords(admin, days)
            notes = sorted(p.stem for p in Path(folder, "handover").iterdir())
        return ended, sorted(path.split("/")[3] for method, path in calls if method == "DELETE"), notes

    def test_only_overdue_ones_end(self):
        self.assertEqual(self.run_with(), (2, ["late", "no-time"], ["new"]))

    def test_all_unused_ones_can_end_now(self):
        self.assertEqual(self.run_with(0), (3, ["late", "new", "no-time"], []))

    def test_the_two_files_for_the_scheduler(self):
        name, files = identity.units()
        self.assertEqual({p.name for p in files}, {name + ".service", name + ".timer"})
        self.assertIn(f'"{identity.HOME}/identity.py" expire\n', "".join(files.values()))


class AdminPhone(unittest.TestCase):
    def test_only_an_explicit_none_can_disable_the_app(self):
        with unittest.mock.patch.object(identity, "settings") as settings:
            for value in ("", "::", "00", "ab" * 31, "aa:" * 32, "a:" + "a" * 63, "gg" * 32):
                with self.subTest(value=value), self.assertRaisesRegex(SystemExit, "64 characters"):
                    identity.admin_phone(identity.argparse.Namespace(fingerprint=value))
            settings.assert_not_called()

    def test_one_certificate_and_no_default_phone_origin(self):
        with unittest.mock.patch.object(identity, "settings", return_value={}):
            self.assertEqual(identity.phone_origins(), [])
        finger = "5a" * 32
        with unittest.mock.patch.object(identity, "settings", return_value={"admin_phone": finger}):
            self.assertEqual(identity.phone_origins(), ["android:apk-key-hash:" + base64.urlsafe_b64encode(bytes.fromhex(finger)).decode().rstrip("=")])
        link, = json.loads(identity.phone_links(finger))
        self.assertEqual(link["target"]["package_name"], "com.goreecloud.identity.admin")
        self.assertEqual(link["target"]["sha256_cert_fingerprints"], [":".join(["5A"] * 32)])


class DeploymentFiles(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        home = Path(folder.name)
        patch = unittest.mock.patch.multiple(identity, HOME=home, BACKUPS=home / "backups")
        patch.start()
        self.addCleanup(patch.stop)
        identity.state().mkdir()

    def test_lost_phone_removes_only_its_person_under_shared_lock(self):
        identity.state("admin").mkdir()
        target = identity.state("admin/watchers.json")
        kept = {"key": "b" * 64, "person": "other", "used": 1760000000000}
        removed = {"key": "a" * 64, "person": "fixture", "used": 1760000000000}
        identity.private(target, json.dumps([kept, removed]))
        identity.forget_phones({"id": "fixture"})
        self.assertEqual(json.loads(target.read_text()), [kept])
        self.assertEqual(identity.state("admin/watchers.lock").stat().st_mode & 0o777, 0o600)

    def test_overlapping_writes_publish_whole_files(self):
        target = identity.state("settings.json")
        replace = Path.replace

        def overlap(part, destination):
            with unittest.mock.patch.object(Path, "replace", replace):
                identity.private(target, "second")
            self.assertEqual(target.read_text(), "second")
            return replace(part, destination)

        with unittest.mock.patch.object(Path, "replace", overlap):
            identity.private(target, "first")
        self.assertEqual(target.read_text(), "first")
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(identity.state().iterdir()), [target])

    def test_failed_replace_leaves_only_the_original(self):
        target = identity.state("settings.json")
        target.write_text("original")
        with unittest.mock.patch.object(Path, "replace", side_effect=OSError), self.assertRaises(OSError):
            identity.private(target, "new")
        self.assertEqual(target.read_text(), "original")
        self.assertEqual(list(identity.state().iterdir()), [target])

    def test_failed_backup_can_retry_in_the_same_second(self):
        identity.state("ready").touch()
        identity.state("operator.key").write_text("fixture")
        identity.state("settings.json").write_text("{}")
        previous = identity.BACKUPS / "20260101T000000Z"
        previous.mkdir(parents=True)
        name = "20260102T000000Z"
        args = identity.argparse.Namespace(for_update=False)
        self.addCleanup(identity.os.umask, identity.os.umask(0o077))
        with unittest.mock.patch.object(identity.time, "strftime", return_value=name), \
                unittest.mock.patch.object(identity, "database", return_value=b"-- Dump completed\n"), \
                unittest.mock.patch("builtins.print"):
            with unittest.mock.patch.object(identity, "save_photos", side_effect=OSError), self.assertRaises(OSError):
                identity.backup(args)
            self.assertEqual(list(identity.BACKUPS.iterdir()), [previous])
            identity.backup(args)
        current = identity.BACKUPS / name
        self.assertEqual(identity.saved(), [previous, current])
        manifest = json.loads((current / "manifest.json").read_text())
        self.assertEqual(manifest["made"], name)
        self.assertEqual(set(manifest["sha256"]), {"identity.sql.gz", "operator.key", "photos.tar"})


    def restored_news(self, for_update):
        identity.state("database").mkdir()
        identity.state("admin").mkdir()
        name = "20260102T000000Z"
        folder = identity.BACKUPS / name
        folder.mkdir(parents=True)
        host = "identity.example.org"
        saved = [{"key": "ab" * 32, "person": "fixture", "used": 1760000000000}]
        files = {"identity.sql.gz": identity.gzip.compress(b"-- Dump completed\n"),
                 "operator.key": b"fixture", "watchers.json": json.dumps(saved).encode()}
        for filename, data in files.items():
            (folder / filename).write_bytes(data)
        (folder / "manifest.json").write_text(json.dumps({
            "host": host, "space": identity.SPACE, "made": name,
            "sha256": {filename: hashlib.sha256(data).hexdigest() for filename, data in files.items()},
        }))
        if for_update:
            identity.untouched().write_text(name)
        with unittest.mock.patch.multiple(identity, settings=unittest.mock.DEFAULT,
                                         compose=unittest.mock.DEFAULT, database=unittest.mock.DEFAULT,
                                         remember=unittest.mock.DEFAULT, start=unittest.mock.DEFAULT,
                                         addresses=unittest.mock.DEFAULT, web_server_part=unittest.mock.DEFAULT,
                                         operator=unittest.mock.DEFAULT) as mocks, unittest.mock.patch("builtins.print"):
            mocks["settings"].return_value = {"host": host}
            mocks["web_server_part"].return_value = "fixture"
            identity.restore(identity.argparse.Namespace(folder=str(folder)))
            if for_update:
                mocks["operator"].assert_not_called()
            else:
                mocks["operator"].return_value.assert_called_once_with(
                    f"/{identity.SPACE}/logout-all", method="POST", expected=(200, 204))
        return json.loads(identity.state("admin/watchers.json").read_text()), saved

    def test_old_restore_ends_phone_news_keys(self):
        restored, _ = self.restored_news(False)
        self.assertEqual(restored, [])

    def test_untouched_update_preserves_phone_news_keys(self):
        restored, saved = self.restored_news(True)
        self.assertEqual(restored, saved)

if __name__ == "__main__":
    unittest.main()
