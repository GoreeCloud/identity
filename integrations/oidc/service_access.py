#!/usr/bin/env python3
"""Offline generator for the access-token profile in docs/SERVICE-ACCESS-TOKENS.md.

It prints review records. It contacts no server, holds no secret, and leaves
every client disabled.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from client_registration import CLIENT_ID, RESERVED, build_client
from urllib.parse import urlsplit

SERVICE = re.compile(r"[a-z][a-z0-9]{1,31}\Z")
SCOPE = re.compile(r"[a-z][a-z0-9]{1,31}(?:\.[a-z][a-z0-9]{1,31}){2}\Z")
MAX_LIFETIME_SECONDS = 300
MAX_ASSERTION_SECONDS = 60
PACKAGE = re.compile(r"[a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*){2,}\Z")
CALLBACK = re.compile(r"/[a-z][a-z-]{1,31}\Z")
ROLE = re.compile(r"[a-z][A-Za-z]{2,31}\Z")
PROGRAM_NAME = re.compile(r"[A-Z][A-Za-z0-9]{1,30}(?: [A-Z][A-Za-z0-9]{0,30}){0,3}\Z")
PERMISSION = re.compile(r"[a-z][a-z0-9]{1,31}\.[a-z][a-z0-9]{1,31}\Z")
MAX_ASSISTANT_DAYS = 90
COORDINATE = re.compile(r"[A-Za-z0-9_-]{43}\Z")
# The engine's built-in service_account scope writes these into each token.
CALLER_NETWORK_CLAIMS = frozenset({"clientHost", "clientAddress"})

# The engine's own scope. It names the administration interface as the token's audience.
ADMINISTRATION = "kc-admin-api"


def api_id(service):
    if not isinstance(service, str) or not SERVICE.fullmatch(service):
        raise ValueError("Invalid service name")
    return service + "-api"


def _scopes(scopes):
    if not isinstance(scopes, (list, tuple)) or not scopes or len(set(scopes)) != len(scopes):
        raise ValueError("Name at least one distinct scope")
    if not all(isinstance(s, str) and SCOPE.fullmatch(s) for s in scopes):
        raise ValueError("Scopes use service.resource.action")
    return list(scopes)


def build_scope(scope):
    """A scope that also names the one service allowed to accept the token."""
    _scopes([scope])
    audience = api_id(scope.split(".")[0])
    return {
        "name": scope, "protocol": "openid-connect",
        "description": f"Allows {scope} at {audience}",
        "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "true"},
        "protocolMappers": [{
            "name": audience + "-audience", "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "config": {"included.client.audience": audience, "access.token.claim": "true",
                       "introspection.token.claim": "true", "id.token.claim": "false"}}],
    }


def _confidential(client_id):
    if not isinstance(client_id, str) or not CLIENT_ID.fullmatch(client_id) or client_id in RESERVED:
        raise ValueError("Invalid or reserved client ID")
    return {
        "clientId": client_id, "enabled": False, "publicClient": False, "bearerOnly": False,
        "protocol": "openid-connect", "standardFlowEnabled": False,
        "directAccessGrantsEnabled": False, "implicitFlowEnabled": False,
        "serviceAccountsEnabled": False, "fullScopeAllowed": False,
        "clientAuthenticatorType": "client-secret", "redirectUris": [], "webOrigins": [],
        "defaultClientScopes": [], "optionalClientScopes": [], "attributes": {},
    }


def _sign_in_with_key(client, public_keys):
    """Replace the shared secret with public keys. Two are allowed while one is replaced."""
    if public_keys is None:
        return client
    keys = public_keys.get("keys") if isinstance(public_keys, dict) and len(public_keys) == 1 else None
    if not isinstance(keys, list) or len(keys) not in (1, 2):
        raise ValueError("Name one or two public keys")
    for key in keys:
        # An exact list of fields also refuses a private key.
        if not isinstance(key, dict) or set(key) != {"kty", "crv", "x", "y", "kid", "alg", "use"} \
                or (key["kty"], key["crv"], key["alg"], key["use"]) != ("EC", "P-256", "ES256", "sig") \
                or not all(isinstance(key[n], str) and COORDINATE.fullmatch(key[n]) for n in ("x", "y")):
            raise ValueError("Keys must be public P-256 signing keys for ES256")
        # RFC 7638: the key ID follows from the key, so it cannot name another one.
        named = json.dumps({n: key[n] for n in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True)
        if key["kid"] != base64.urlsafe_b64encode(hashlib.sha256(named.encode()).digest()).decode().rstrip("="):
            raise ValueError("The key ID does not match the key")
    if len({key["kid"] for key in keys}) != len(keys):
        raise ValueError("Name each key once")
    client["clientAuthenticatorType"] = "client-jwt"
    client["attributes"].update({
        "use.jwks.string": "true", "use.jwks.url": "false",
        "jwks.string": json.dumps({"keys": keys}, separators=(",", ":"), sort_keys=True),
        "token.endpoint.auth.signing.alg": "ES256",
        "token.endpoint.auth.signing.max.exp": str(MAX_ASSERTION_SECONDS)})
    return client


def _token_policy(client):
    client["attributes"].update({"access.token.header.type.rfc9068": "true",
                                 "access.token.signed.response.alg": "RS256",
                                 "access.token.lifespan": str(MAX_LIFETIME_SECONDS)})


def _client_id_claim(client_id):
    # RFC 9068 requires client_id. The engine adds it only for service accounts.
    return {
        "name": "client-id", "protocol": "openid-connect",
        "protocolMapper": "oidc-hardcoded-claim-mapper",
        "config": {"claim.name": "client_id", "claim.value": client_id, "jsonType.label": "String",
                   "access.token.claim": "true", "introspection.token.claim": "true",
                   "id.token.claim": "false", "userinfo.token.claim": "false"}}


def build_api(service, forwards=(), public_keys=None):
    """The receiving service. It can never obtain a token of its own.

    With forwards, it can also exchange a caller's token for one that names an
    owning service. Without them it can only introspect.
    """
    client = _sign_in_with_key(_confidential(api_id(service)), public_keys)
    if not forwards:
        return client
    if any(isinstance(s, str) and s.split(".")[0] == service for s in _scopes(forwards)):
        raise ValueError("A service does not forward calls to itself")
    # Revoking a caller's token does not end one already exchanged from it.
    if any(s.split(".")[2] != "read" for s in forwards):
        raise ValueError("A service forwards reads only")
    client["defaultClientScopes"] = ["basic"]
    client["optionalClientScopes"] = list(forwards)
    client["attributes"].update({
        "standard.token.exchange.enabled": "true",
        "standard.token.exchange.enableRefreshRequestedTokenType": "NO",
        # An exchanged token never outlives the caller's own token.
        "standard.token.exchange.allowTokenExpirationAfterSubjectTokenExpiration": "false"})
    _token_policy(client)
    client["protocolMappers"] = [_client_id_claim(client["clientId"])]
    return client


def _account_name():
    # Only the app's own ID token carries the name. A service that receives the
    # access token never sees it.
    return {
        "name": "account-name", "protocol": "openid-connect",
        "protocolMapper": "oidc-usermodel-attribute-mapper",
        "config": {"user.attribute": "username", "claim.name": "preferred_username", "jsonType.label": "String",
                   "id.token.claim": "true", "access.token.claim": "false",
                   "introspection.token.claim": "false", "userinfo.token.claim": "false"}}


def _name_and_email():
    # As with the account name: for the app itself, never for the service.
    only_the_app = {"id.token.claim": "true", "access.token.claim": "false",
                    "introspection.token.claim": "false", "userinfo.token.claim": "false"}
    return [{"name": "email-address", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-attribute-mapper",
             "config": {"user.attribute": "email", "claim.name": "email", "jsonType.label": "String", **only_the_app}},
            {"name": "full-name", "protocol": "openid-connect", "protocolMapper": "oidc-full-name-mapper", "config": only_the_app}]


def build_person_client(client_id, kind, redirect_uri, scopes, logout_uri=None, account_name=False, public_keys=None, name_and_email=False):
    """An app that calls a service for a signed-in person.

    With account_name, the app also learns the person's account name, so that it
    can show whose account is open. It learns nothing else from the profile.
    With name_and_email, it learns these two as well. The service never does.

    With public_keys, an app that runs on its own server signs in with its key.
    An app on a person's device cannot keep one, so it stays a public client.
    """
    if public_keys is not None and kind != "web":
        raise ValueError("Only an app with its own server can sign in with a key")
    if type(account_name) is not bool or type(name_and_email) is not bool:
        raise ValueError("Invalid account name selection")
    if isinstance(client_id, str) and client_id.endswith("-api"):
        raise ValueError("The -api suffix is reserved for receiving services")
    client = _sign_in_with_key(build_client(client_id, kind, redirect_uri, logout_uri), public_keys)
    client["optionalClientScopes"] = _scopes(scopes)
    _token_policy(client)
    client["protocolMappers"] = [_client_id_claim(client_id)] + ([_account_name()] if account_name else []) + (_name_and_email() if name_and_email else [])
    return client


def build_gate_client(client_id, redirect_uri, logout_uri, public_keys, full_name=False, own_roles=False):
    """An app that signs people in on its own server, or with a gate in front of it.

    It learns the fixed ID of the account and nothing else about the person. No
    service accepts the token. With full_name, it also learns the person's name.
    With own_roles, its ID token says what the owner lets the person do in this
    one app, so that the app can check that itself as well.
    """
    if type(full_name) is not bool or type(own_roles) is not bool:
        raise ValueError("Invalid selection of what the app learns")
    if public_keys is None:
        raise ValueError("The gate signs in with a key")
    if isinstance(client_id, str) and client_id.endswith("-api"):
        raise ValueError("The -api suffix is reserved for receiving services")
    client = _sign_in_with_key(build_client(client_id, "web", redirect_uri, logout_uri), public_keys)
    _token_policy(client)
    client["protocolMappers"] = [_client_id_claim(client_id)] + (_name_and_email()[1:] if full_name else []) + ([_own_roles(client_id)] if own_roles else [])
    return client


def _own_roles(client_id):
    # Roles of this app only, in its own ID token only.
    return {"name": "own-roles", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-client-role-mapper",
            "config": {"usermodel.clientRoleMapping.clientId": client_id, "claim.name": "roles", "jsonType.label": "String", "multivalued": "true",
                       "id.token.claim": "true", "access.token.claim": "false", "introspection.token.claim": "false", "userinfo.token.claim": "false"}}


def _words(text, longest):
    if not isinstance(text, str) or not text.strip() or len(text) > longest or not text.isprintable() or set(text) & set("<>&$|"):
        raise ValueError("Say it in plain words")
    return text


def build_permission(permission, title, text, place=1):
    """One thing that the owner lets an outside app do. The approval page shows both texts, in the order of the places."""
    if not isinstance(permission, str) or not PERMISSION.fullmatch(permission):
        raise ValueError("Permissions use service.action")
    title, text = _words(title, 40), _words(text, 120)
    if type(place) is not int or not 1 <= place <= 20:
        raise ValueError("Name a place from 1 to 20")
    return {"name": permission, "protocol": "openid-connect", "description": text,
            "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "true", "consent.screen.text": f"{title}|{text}", "gui.order": str(place)},
            "protocolMappers": []}


def build_assistant_client(client_id, redirect_uri, permissions, days, service, stays):
    """An outside assistant that works with one service for its owner, such as Claude with Mesh.

    It runs on somebody else's servers and cannot sign in with a key, so this is
    the one kind of client with a shared secret. In return:
    - only one exact address receives the answer, and PKCE protects it,
    - the person approves each permission on a page of Identity,
    - the token names this client alone, so no other service accepts it, and says
      whether a second factor was used,
    - it stays signed in for a fixed number of days. Using it does not add any.

    The approval page names the service, and says in words how long that is.
    """
    if not isinstance(permissions, (list, tuple)) or not permissions or len(set(permissions)) != len(permissions) \
            or not all(isinstance(p, str) and PERMISSION.fullmatch(p) for p in permissions):
        raise ValueError("Name at least one distinct permission")
    if type(days) is not int or not 1 <= days <= MAX_ASSISTANT_DAYS:
        raise ValueError(f"Name 1 to {MAX_ASSISTANT_DAYS} days")
    if isinstance(client_id, str) and client_id.endswith("-api"):
        raise ValueError("The -api suffix is reserved for receiving services")
    client = build_client(client_id, "web", redirect_uri)
    client["consentRequired"] = True
    # Not left to the assistant: without it, the sign-in would end after half an hour without use.
    client["defaultClientScopes"].append("offline_access")
    client["optionalClientScopes"] = list(permissions)
    _token_policy(client)
    client["attributes"].update({"client.offline.session.max.lifespan": str(days * 86400),
                                 "approval.service": _words(service, 40), "approval.stays": _words(stays, 40)})
    client["protocolMappers"] = [
        _client_id_claim(client_id),
        {"name": "own-audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
         "config": {"included.client.audience": client_id, "access.token.claim": "true",
                    "introspection.token.claim": "true", "id.token.claim": "false"}},
        # The engine leaves this out of its answer about a token, so the service reads it in the token.
        {"name": "sign-in-methods", "protocol": "openid-connect", "protocolMapper": "oidc-amr-mapper",
         "config": {"access.token.claim": "true", "id.token.claim": "false"}}]
    return client


def _on_phone(package, callback):
    """A web address for the general rules, and the app's real one."""
    if not isinstance(package, str) or not PACKAGE.fullmatch(package) or not isinstance(callback, str) or not CALLBACK.fullmatch(callback):
        raise ValueError("Name the app's package and one plain callback path")
    return "https://phone.invalid" + callback, f"{package}:{callback}"


def build_phone_app(client_id, package, callback, scopes, account_name=False, name_and_email=False, stays=True):
    """An app that is installed on a phone. It has no key, and it stays signed in.

    With name_and_email, the app can also show the person's own profile. An app
    that needs Identity only once, such as to get a password from its own
    server, leaves stays out and gets no long sign-in at all.

    Only the app with this package name receives the answer, if the phone keeps
    to that. PKCE protects the answer when another app claims the same name.
    """
    if type(name_and_email) is not bool or type(stays) is not bool:
        raise ValueError("Say yes or no")
    placeholder, address = _on_phone(package, callback)
    client = build_person_client(client_id, "native", placeholder, scopes, account_name=account_name)
    client["redirectUris"] = [address]
    if stays:
        client["optionalClientScopes"].append("offline_access")
    if name_and_email:
        client["protocolMappers"] += _name_and_email()
    return client


def build_browser_app(client_id, redirect_uri, roles):
    """An app whose page runs in the browser and whose own server checks the token.

    The page cannot keep a key, so this is a public client. The token names the
    app itself, and no other service accepts it. Roles say who may use the app.
    The person's name and email address are not in the access token: the app's
    server asks Identity for them, which also shows that the session still exists.
    """
    if not isinstance(roles, (list, tuple)) or not roles or len(set(roles)) != len(roles) \
            or not all(isinstance(r, str) and ROLE.fullmatch(r) for r in roles):
        raise ValueError("Name at least one distinct role")
    address = urlsplit(redirect_uri) if isinstance(redirect_uri, str) else None
    # The same page receives the sign-in and the sign-out.
    client = build_client(client_id, "native", redirect_uri, redirect_uri)
    if address.scheme != "https":
        raise ValueError("An app in the browser needs HTTPS")
    client["webOrigins"] = [f"https://{address.netloc}"]
    return _for_own_server(client, client_id)


def _for_own_server(client, app):
    """The token names the app itself, and says who may use it."""
    _token_policy(client)

    def shown(mapper, name, access=False, **config):
        return {"name": name, "protocol": "openid-connect", "protocolMapper": mapper,
                "config": {**config, "id.token.claim": "false" if access else "true", "userinfo.token.claim": "true",
                           "access.token.claim": "true" if access else "false", "introspection.token.claim": "false"}}

    client["protocolMappers"] = [
        _client_id_claim(client["clientId"]),
        {"name": "own-audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
         "config": {"included.client.audience": app, "access.token.claim": "true",
                    "introspection.token.claim": "true", "id.token.claim": "false"}},
        shown("oidc-usermodel-client-role-mapper", "own-roles", access=True, **{
            "claim.name": "roles", "jsonType.label": "String", "multivalued": "true", "usermodel.clientRoleMapping.clientId": app}),
        shown("oidc-usermodel-attribute-mapper", "account-name", **{
            "user.attribute": "username", "claim.name": "preferred_username", "jsonType.label": "String"}),
        shown("oidc-usermodel-attribute-mapper", "email-address", **{
            "user.attribute": "email", "claim.name": "email", "jsonType.label": "String"}),
        shown("oidc-full-name-mapper", "full-name")]
    return client


def build_account_page(client_id, host):
    """Identity's own page "My account". It runs in the browser, so it has no key.

    Its token is for the engine's account interface, which only the entrance can
    reach. An administrator afterwards names the exact roles that it may carry.
    """
    client = build_client(client_id, "native", f"https://{host}/account/", f"https://{host}/signed-out")
    client["webOrigins"] = [f"https://{host}"]
    return _for_the_account(client)


def build_account_phone(client_id, package, callback):
    """My account as an app on a phone. It has no key either, but it stays signed in."""
    client = build_client(client_id, "native", _on_phone(package, callback)[0])
    client["redirectUris"] = [_on_phone(package, callback)[1]]
    client["optionalClientScopes"].append("offline_access")
    return _for_the_account(client)


def _for_the_account(client):
    """The token is for the engine's account interface."""
    client_id = client["clientId"]
    _token_policy(client)
    client["protocolMappers"] = [
        _client_id_claim(client_id),
        {"name": "account-audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
         "config": {"included.client.audience": "account", "access.token.claim": "true", "introspection.token.claim": "true", "id.token.claim": "false"}},
        {"name": "roles", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-client-role-mapper",
         "config": {"claim.name": "resource_access.${client_id}.roles", "jsonType.label": "String", "multivalued": "true", "access.token.claim": "true",
                    "introspection.token.claim": "true", "id.token.claim": "false", "userinfo.token.claim": "false"}},
        # The engine removes a passkey only for a token that says how the person signed in.
        {"name": "sign-in-level", "protocol": "openid-connect", "protocolMapper": "oidc-acr-mapper",
         "config": {"access.token.claim": "true", "introspection.token.claim": "true", "id.token.claim": "false"}}]
    return client


def build_phone_part(client_id, package, callback, app):
    """The phone app of an app that also has a page in the browser.

    It is a client of its own, because it stays signed in, which the page may not.
    Its token names the same app and holds the same roles. For that, this client
    also needs the app's roles in its scope mappings.
    """
    if not isinstance(app, str) or not CLIENT_ID.fullmatch(app) or app == client_id:
        raise ValueError("Name the app's own client")
    client = build_client(client_id, "native", _on_phone(package, callback)[0])
    client["redirectUris"] = [_on_phone(package, callback)[1]]
    client["optionalClientScopes"].append("offline_access")
    return _for_own_server(client, app)


def build_service_client(client_id, scopes, public_keys=None):
    """A service that calls another service as itself. No person can sign in with it."""
    client = _sign_in_with_key(_confidential(client_id), public_keys)
    if client_id.endswith("-api"):
        raise ValueError("The -api suffix is reserved for receiving services")
    client["serviceAccountsEnabled"] = True
    client["defaultClientScopes"] = ["basic"]
    client["optionalClientScopes"] = _scopes(scopes)
    client["attributes"]["client_credentials.use_refresh_token"] = "false"
    _token_policy(client)
    return client


def build_program_part(client_id, app, name, public_keys):
    """A program of the owner that uses an app of people, as an account of its own.

    Its token names that app, like the token of the app's own page. Nobody can sign
    in with it, and it cannot renew a token: it signs in again with its key. The app
    asks Identity who it is and learns this name. As with a phone app, it also needs
    the app's roles in its scope mappings, and its own account needs one of them.
    """
    if public_keys is None:
        raise ValueError("A program signs in with a key")
    if not isinstance(app, str) or not CLIENT_ID.fullmatch(app) or app == client_id:
        raise ValueError("Name the app's own client")
    if not isinstance(name, str) or not PROGRAM_NAME.fullmatch(name):
        raise ValueError("Name the program in plain words")
    client = _sign_in_with_key(_confidential(client_id), public_keys)
    if client_id.endswith("-api"):
        raise ValueError("The -api suffix is reserved for receiving services")
    client.update({"serviceAccountsEnabled": True, "defaultClientScopes": ["basic"]})
    client["attributes"]["client_credentials.use_refresh_token"] = "false"
    kept = [m for m in _for_own_server(client, app)["protocolMappers"] if m["name"] in ("own-audience", "own-roles")]
    client["protocolMappers"] = kept + [{
        "name": "program-name", "protocol": "openid-connect", "protocolMapper": "oidc-hardcoded-claim-mapper",
        "config": {"claim.name": "name", "claim.value": name, "jsonType.label": "String", "userinfo.token.claim": "true",
                   "access.token.claim": "false", "id.token.claim": "false", "introspection.token.claim": "false"}}]
    return client


def build_operator_client(client_id, public_keys):
    """The program that looks after accounts. It signs in only with a key.

    An administrator afterwards gives exact realm-management roles both to its
    service account and to its tokens. Without them it can do nothing.
    """
    if public_keys is None:
        raise ValueError("An operator signs in with a key")
    client = _sign_in_with_key(_confidential(client_id), public_keys)
    client.update({"serviceAccountsEnabled": True, "defaultClientScopes": ["basic", "roles", ADMINISTRATION]})
    client["attributes"]["client_credentials.use_refresh_token"] = "false"
    _token_policy(client)
    return client


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="record", required=True)
    api = sub.add_parser("api")
    api.add_argument("--service", required=True)
    api.add_argument("--forwards", action="append", default=[], metavar="SCOPE",
                     help="scope of an owning service that this service may call for its callers")
    sub.add_parser("scope").add_argument("--scope", required=True)
    person, service = sub.add_parser("person-client"), sub.add_parser("service-client")
    for item in (person, service):
        item.add_argument("--client-id", required=True)
        item.add_argument("--scope", action="append", required=True)
    for item in (api, person, service):
        item.add_argument("--public-keys", type=Path, metavar="FILE",
                          help="output of client-key; the service then signs in with its key, not a shared secret")
    person.add_argument("--kind", required=True, choices=("native", "web"))
    person.add_argument("--redirect-uri", required=True)
    person.add_argument("--logout-uri")
    person.add_argument("--account-name", action="store_true", help="let the app show whose account is open")
    args = parser.parse_args()
    try:
        keys = None
        if getattr(args, "public_keys", None):
            keys = json.loads(args.public_keys.read_text(encoding="utf-8"))
            if keys is None:  # Never fall back to a shared secret.
                raise ValueError("Name one or two public keys")
        if args.record == "api":
            result = build_api(args.service, args.forwards, keys)
        elif args.record == "scope":
            result = build_scope(args.scope)
        elif args.record == "service-client":
            result = build_service_client(args.client_id, args.scope, keys)
        else:
            result = build_person_client(args.client_id, args.kind, args.redirect_uri, args.scope, args.logout_uri,
                                         args.account_name, keys)
    except OSError:
        parser.error("Cannot read the public keys")
    except ValueError as exc:
        parser.error("The public keys are not JSON" if isinstance(exc, json.JSONDecodeError) else str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
