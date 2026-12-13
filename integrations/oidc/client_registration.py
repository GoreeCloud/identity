#!/usr/bin/env python3
"""Offline, disabled-by-default Keycloak client representation generator."""
import argparse
import ipaddress
import json
import re
from urllib.parse import urlsplit

CLIENT_ID = re.compile(r"[a-z][a-z0-9-]{2,63}\Z")
HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
PATH = re.compile(r"/[A-Za-z0-9._~/-]+\Z")
RESERVED = {"account", "account-console", "admin-cli", "broker", "realm-management", "security-admin-console"}


def exact_callback(uri, kind):
    if not isinstance(uri, str) or len(uri) > 512 or not uri.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in uri):
        raise ValueError("Invalid callback syntax")
    if any(c in uri for c in "*%?#\\"):
        raise ValueError("Wildcards, escapes, query and fragment are not supported")
    try:
        p = urlsplit(uri)
        port = p.port
    except ValueError:
        raise ValueError("Invalid callback authority") from None
    if p.username is not None or p.password is not None or not p.hostname or not PATH.fullmatch(p.path):
        raise ValueError("Callback requires exact host and nonempty path, without userinfo")
    if "//" in p.path or any(part in (".", "..") for part in p.path.split("/")):
        raise ValueError("Ambiguous callback path")
    host = p.hostname
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        addr = None
    if addr is not None:
        if host != "127.0.0.1":
            raise ValueError("Only explicit IPv4 loopback IP callbacks are supported")
    elif host == "localhost" or "." not in host or not all(HOST.fullmatch(label) for label in host.split(".")) or not re.fullmatch(r"[a-z][a-z0-9-]*", host.rsplit(".", 1)[1]):
        raise ValueError("Use a fully qualified DNS name or explicit loopback IP")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid callback port")
    authority = host + (":" + str(port) if port is not None else "")
    if p.netloc != authority or uri != p.geturl():
        raise ValueError("Callback must use canonical lowercase host and explicit syntax")
    if p.scheme == "http":
        if kind != "native" or host != "127.0.0.1" or port is None:
            raise ValueError("HTTP allowed only for native explicit loopback")
    elif p.scheme != "https":
        raise ValueError("Only HTTPS or native HTTP loopback is supported")
    return uri


def build_client(client_id, kind, redirect_uri, logout_uri=None, profile=False):
    """Generate a review artifact; activation/secret provisioning are separate."""
    if not isinstance(client_id, str) or not CLIENT_ID.fullmatch(client_id) or client_id in RESERVED:
        raise ValueError("Invalid or reserved client ID")
    if kind not in ("native", "web") or type(profile) is not bool:
        raise ValueError("Invalid client kind or profile scope selection")
    redirect_uri = exact_callback(redirect_uri, kind)
    attributes = {"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": "-"}
    if logout_uri is not None:
        attributes["post.logout.redirect.uris"] = exact_callback(logout_uri, kind)
    result = {
        "clientId": client_id, "enabled": False, "publicClient": kind == "native",
        "protocol": "openid-connect", "standardFlowEnabled": True,
        "directAccessGrantsEnabled": False, "implicitFlowEnabled": False,
        "serviceAccountsEnabled": False, "fullScopeAllowed": False,
        "redirectUris": [redirect_uri], "webOrigins": [],
        # Keycloak basic provides subject/auth_time, not profile disclosure.
        "defaultClientScopes": ["basic", "profile"] if profile else ["basic"],
        "optionalClientScopes": [], "attributes": attributes,
    }
    if kind == "web":
        result["clientAuthenticatorType"] = "client-secret"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--kind", required=True, choices=("native", "web"))
    parser.add_argument("--redirect-uri", required=True)
    parser.add_argument("--logout-uri")
    parser.add_argument("--profile", action="store_true")
    args = parser.parse_args()
    try:
        result = build_client(args.client_id, args.kind, args.redirect_uri, args.logout_uri, args.profile)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
