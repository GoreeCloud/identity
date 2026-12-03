# Competitive and standards audit
- Authentik: OIDC/OAuth2, SAML, LDAP, proxy providers, flexible stages/flows. https://docs.goauthentik.io/add-secure-apps/providers/
- Keycloak: OIDC, SAML, user federation, roles/groups, passkeys and admin controls. https://www.keycloak.org/docs/latest/server_admin/
- Candidate protocol SDK: https://github.com/zitadel/oidc (OpenID-certified library, not automatic certification of this product).
- Alternative: https://github.com/ory/fosite and https://github.com/ory/hydra (Apache-2.0 upstream; verify exact release license).
- OAuth security BCP: https://www.rfc-editor.org/rfc/rfc9700 ; native apps https://www.rfc-editor.org/rfc/rfc8252 ; browser apps https://www.rfc-editor.org/rfc/rfc10017 .
- Passkeys/WebAuthn: https://www.w3.org/TR/webauthn-3/ ; use maintained libraries and Android Credential Manager.
Prioritize OIDC code flow S256 PKCE, exact registered redirects, issuer/audience/nonce/state checking, one-time code redemption, refresh-token rotation/reuse detection, logout/revocation, signing-key rotation and interoperability. Never implement implicit/password grants for new applications. SAML, LDAP, SCIM and proxy access are separate compatibility workstreams after OIDC qualification.
