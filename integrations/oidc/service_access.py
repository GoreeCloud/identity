#!/usr/bin/env python3
"""Offline generator for the access-token profile in docs/SERVICE-ACCESS-TOKENS.md.

It prints review records. It contacts no server, holds no secret, and leaves
every client disabled.
"""
import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from client_registration import CLIENT_ID, RESERVED, build_client

SERVICE = re.compile(r"[a-z][a-z0-9]{1,31}\Z")
SCOPE = re.compile(r"[a-z][a-z0-9]{1,31}(?:\.[a-z][a-z0-9]{1,31}){2}\Z")
MAX_LIFETIME_SECONDS = 300
# The engine's built-in service_account scope writes these into each token.
CALLER_NETWORK_CLAIMS = frozenset({"clientHost", "clientAddress"})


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


def build_api(service, forwards=()):
    """The receiving service. It can never obtain a token of its own.

    With forwards, it can also exchange a caller's token for one that names an
    owning service. Without them it can only introspect.
    """
    client = _confidential(api_id(service))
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


def build_person_client(client_id, kind, redirect_uri, scopes, logout_uri=None, account_name=False):
    """An app that calls a service for a signed-in person.

    With account_name, the app also learns the person's account name, so that it
    can show whose account is open. It learns nothing else from the profile.
    """
    if type(account_name) is not bool:
        raise ValueError("Invalid account name selection")
    if isinstance(client_id, str) and client_id.endswith("-api"):
        raise ValueError("The -api suffix is reserved for receiving services")
    client = build_client(client_id, kind, redirect_uri, logout_uri)
    client["optionalClientScopes"] = _scopes(scopes)
    _token_policy(client)
    client["protocolMappers"] = [_client_id_claim(client_id)] + ([_account_name()] if account_name else [])
    return client


def build_service_client(client_id, scopes):
    """A service that calls another service as itself. No person can sign in with it."""
    client = _confidential(client_id)
    if client_id.endswith("-api"):
        raise ValueError("The -api suffix is reserved for receiving services")
    client["serviceAccountsEnabled"] = True
    client["defaultClientScopes"] = ["basic"]
    client["optionalClientScopes"] = _scopes(scopes)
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
    person.add_argument("--kind", required=True, choices=("native", "web"))
    person.add_argument("--redirect-uri", required=True)
    person.add_argument("--logout-uri")
    person.add_argument("--account-name", action="store_true", help="let the app show whose account is open")
    args = parser.parse_args()
    try:
        if args.record == "api":
            result = build_api(args.service, args.forwards)
        elif args.record == "scope":
            result = build_scope(args.scope)
        elif args.record == "service-client":
            result = build_service_client(args.client_id, args.scope)
        else:
            result = build_person_client(args.client_id, args.kind, args.redirect_uri, args.scope, args.logout_uri,
                                         args.account_name)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
