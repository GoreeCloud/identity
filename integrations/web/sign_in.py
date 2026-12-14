"""Server-rendered GC UI sign-in control; delegates authentication to the app."""
from html import escape
import re

_PATH = re.compile(r"/[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*\Z")
_CSRF = re.compile(r"[A-Za-z0-9._~+/=-]{16,512}\Z")


def _render_form(action, csrf_token, available, label, button_class):
    if type(available) is not bool:
        raise ValueError("available must be a boolean")
    if not isinstance(action, str) or len(action) > 200 or not _PATH.fullmatch(action):
        raise ValueError("Expected a canonical same-origin POST route")
    if not isinstance(csrf_token, str) or not _CSRF.fullmatch(csrf_token):
        raise ValueError("Expected a server-generated CSRF token")
    disabled = "" if available else " disabled"
    return (
        f'<form method="post" action="{escape(action, quote=True)}">'
        f'<input type="hidden" name="csrf_token" value="{escape(csrf_token, quote=True)}">'
        f'<button class="{button_class}" type="submit"{disabled}>'
        f'{label}</button></form>'
    )


def render_sign_in_form(action, csrf_token, *, available=True):
    """Return native HTML. The app must validate CSRF and own the OIDC flow.

    The action is a same-origin, root-relative application POST endpoint.
    No issuer, password, token exchange or external navigation is implemented here.
    Use a trusted server-generated CSRF token. Render unavailable controls disabled.
    """
    form = _render_form(action, csrf_token, available,
                        "Sign In with Identity", "gc-button gc-button--lg")
    status = "" if available else '<p class="gc-support" role="status">Identity sign-in is unavailable.</p>'
    return form.removesuffix("</form>") + status + "</form>"

def render_sign_in_options(action, csrf_token, *, available=True,
                           email_password_action=None, email_password_qualified=False):
    """Render the founder-directed order without collecting credentials.

    The qualified flag is trusted server configuration, not a user preference
    or a result of endpoint discovery. It requires an already-qualified
    Identity-controlled email/password flow. The consumer must enforce the
    same policy at its POST routes. This renderer does not select IdP methods.
    """
    if type(email_password_qualified) is not bool:
        raise ValueError("email_password_qualified must be a boolean")
    if email_password_qualified != (email_password_action is not None):
        raise ValueError("Email/password route requires explicit qualification")
    if email_password_action == action:
        raise ValueError("Authentication options require distinct POST routes")
    primary = _render_form(action, csrf_token, available,
                           "Sign in with Identity", "gc-button gc-button--lg")
    secondary = ""
    if email_password_qualified:
        secondary = _render_form(email_password_action, csrf_token, available,
                                 "Sign in with email and password", "gc-button")
    status = "" if available else '<p class="gc-support" role="status">Identity sign-in is unavailable.</p>'
    return '<div class="gc-stack">' + primary + secondary + status + '</div>'
