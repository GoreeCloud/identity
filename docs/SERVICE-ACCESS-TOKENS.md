# Access tokens for GoreeCloud services

| Document control | Value |
| --- | --- |
| Internal document revision | rev.33 |
| External document version | 0.1 (development draft) |
| Last edited | 2027-01-02T19:39:04+00:00 |
| Status | Approved by the founder on December 21, 2026; [calling another service for a caller](#calling-another-service-for-a-caller) approved on December 22, 2026; [signing in with a key](#signing-in-with-a-key) approved on December 22, 2026; tested only in disposable fixtures; no deployment |
| Owning source | GoreeCloud/identity/docs/SERVICE-ACCESS-TOKENS.md |

This profile says what a GoreeCloud service must require of an access token before it answers a call. [Sign In with Identity](SIGN-IN-WITH-IDENTITY.md) covers the other half: how an app signs a person in. GoreeCloud Mesh is the first intended user ([issue #5](https://github.com/GoreeCloud/identity/issues/5)).

It narrows existing standards and adds no protocol or cryptography: OAuth 2.0, [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) (access-token format), [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) (security practice), [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) (introspection), [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009) (revocation) and [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) (bearer errors).

A valid token proves who is calling and what they were allowed to ask for. It does not grant the call. The service still makes its own decision about the resource, and consent and security checks stay separate.

## The rules

| Topic | Rule |
| --- | --- |
| Audience | Each receiving service has one client ID, `<service>-api`, for example `mesh-api`. `aud` must be exactly that value. A token that names several services is refused. |
| Token type | The JWT header `typ` must be `at+jwt`. This refuses ID tokens and refresh tokens. |
| Scope | Named `service.resource.action`, for example `mesh.status.read`. The service requires the exact scope for the operation. No wildcards or prefixes. |
| Caller | `client_id` and `azp` must match and be on the service's own list, which marks each client as `person` or `service`. |
| Person or service | A person's token has `auth_time`; a service account's token does not. One client is never both. |
| Identity Space | Each Space is a separate issuer. A service trusts one exact issuer per verifier, chosen by its own configuration and never from the token. |
| Principal | The pair of `iss` and `sub`. Never an email address, username or client name. |
| Lifetime | At most 300 seconds from `iat` to `exp`, checked by the service as well as set by Identity. Clock tolerance is 5 seconds. |
| Algorithm | RS256 only for now. Adding another is a reviewed profile change. |
| Keys | From the issuer's own JWKS address. Cached for at most 300 seconds. An unknown key ID triggers one refresh, at most every 30 seconds. |
| Bound or delegated tokens | Tokens with `cnf`, `act` or `may_act` are refused until a later version defines the extra checks. |

Refusals use standard answers: 401 `invalid_token`, 403 `insufficient_scope`, and 503 when keys or introspection are unavailable. An outage never becomes an acceptance. Never log a token.

## When a revoked token stops working

Offline validation checks the signature and claims without contacting Identity. It cannot see a revoked token, a disabled client, a disabled account or a logout. Such a token keeps working until it expires: **up to 305 seconds**, including clock tolerance.

Introspection asks Identity each time and refuses at once. Identity answers only a service that is in the token's audience.

- **Offline validation is enough** for low-impact reads, such as a service health status.
- **Introspection is required** for any write, anything administrative, any personal or family data, and any action that cannot be undone. If Identity cannot be reached, the call is refused.

Withdrawing a signing key has the same kind of delay. A running service can trust a withdrawn key for up to 300 seconds. After a suspected key theft, restart receiving services or clear their key cache.

For a planned rotation, add the new key first. Keep the old one published for at least 10 minutes after Identity stops signing with it, so that every token it signed has expired.

## Calling another service for a caller

Sometimes a service answers by reading from another one. Mesh reads a status that Wardveil owns. The owner must still learn who is asking, so that it can decide for itself. The caller's token cannot be passed on, because it names only Mesh.

Instead, Mesh exchanges it at Identity for a new token that names only the owner ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)). Mesh is then an **intermediary**.

| Topic | Rule |
| --- | --- |
| Who may exchange | Only a receiving service registered to forward, and only a token that already names it. It still cannot obtain a token of its own or choose a person. |
| What it gets | One access token with exactly one owner as audience and one registered read scope of that owner. Never a refresh or ID token. |
| Identity | `sub` stays the original caller. `client_id` and `azp` name the intermediary. |
| Lifetime | Never later than the caller's own token. |
| At the owner | The owner lists the intermediary as `intermediary` in its own registry. `auth_time` then tells a person from a service account. All other rules above still apply. |
| The owner's decision | The owner decides from `iss` plus `sub`, and may also limit what the intermediary can do. A valid token alone is not permission. |
| Handling | Use an exchanged token for one call. Do not store, log or share it. |
| Further hops | Not allowed. An owner is not registered to exchange again. |

**What this protects against.** A compromised intermediary cannot invent a caller. It can still misuse tokens that callers send it, for the scopes it may forward, until those tokens expire: at most 305 seconds. Register as few forwarding scopes as possible.

**What the owner cannot see.** The token does not name the app the caller started from. The engine can record that chain only with a preview feature, which stays off.

**Revocation.** What happens to a token that was already exchanged:

| Event | New exchanges | Token already exchanged, checked online |
| --- | --- | --- |
| The person signs out, or an administrator signs them out | Refused at once | Refused at once |
| The intermediary's registration is disabled | Refused at once | Refused at once |
| Only the caller's own token is revoked (person or service account) | Refused at once | **Accepted until it expires** |

The last row is how the engine works, not a choice. So:

- Forwarding is for reads only. The generator refuses other scopes.
- The intermediary checks the caller's original token online before the exchange, and again before it discloses the answer.
- The owner still checks the exchanged token online, to catch the first two rows.

An exchange is one extra request to Identity per call, and fails if Identity is unavailable.

## First scope

`mesh.status.read` is suitable as the first scope. It is read-only, reveals no personal data and can be checked offline. It covers only the status answer, not capability search, other reads or any action.

GoreeShield owns two more, approved by the founder on December 22, 2026 and received by `shield-api`: `shield.choices.read` and `shield.choices.write`. They cover a person's own privacy choices, so both always need introspection, and only a person's app may use them. A service account is refused.

GoreeShield owns a third, approved by the founder on December 23, 2026 and also received by `shield-api`: `shield.consent.read`. It lets a service that the owner listed ask whether the person it is serving allowed one purpose, and nothing else. It always needs introspection. Only an intermediary with an [exchanged token](#calling-another-service-for-a-caller) may use it, never an app or a service account. Open Sync (`opensync-api`) is the first one registered to forward it, and asks before every read and write. See [how a service asks](https://github.com/GoreeCloud/goreeshield/blob/main/docs/identity-connection.md#how-a-service-asks).

GoreeShield owns a fourth, approved by the founder on December 24, 2026 and also received by `shield-api`: `shield.withdrawals.read`. It lets a program that the owner listed ask since when one person has turned off one purpose, so that it can delete what it still holds. Nobody is signed in then, so this is the one GoreeShield scope for a service account, and the only thing that account may do. It always needs introspection. The first program is `opensync-cleanup`, with a key of its own. It is separate from `opensync-api`, which can never obtain a token for itself. See [how a program learns that it must delete](https://github.com/GoreeCloud/goreeshield/blob/main/docs/identity-connection.md#how-a-program-learns-that-it-must-delete).

Open Sync owns two more, approved by the founder on December 22, 2026 and received by `opensync-api`: `opensync.state.read` and `opensync.state.write`. They cover a person's synchronized app data, so both always need introspection, and only a person's app may use them. Open Sync also requires the calling device's own secret. Its [Rust verifier](https://github.com/GoreeCloud/open-sync/blob/main/adapters/identity/README.md) signs in with a key and is [tested against the engine](#reference-check-and-tests).

Open Sync owns a third, approved by the founder on December 23, 2026 and also received by `opensync-api`: `opensync.devices.manage`. It lets an operator approve and remove devices and end a lock-out. It always needs introspection. Only people whom the owner named may use it, through an app of its own, with a sign-in within the last five minutes. An everyday sync sign-in never carries it, and it opens no one's data. A service account is refused. See [operators](https://github.com/GoreeCloud/open-sync/blob/main/docs/RECOVERY-GATEWAY.md#operators).

GoreeCloud Database owns two more, approved by the founder on December 22, 2026 and received by `database-api`: `database.rows.read` and `database.rows.write`. They cover rows that an app stores, which can be personal, so both always need introspection. A person's app or a registered service may use them, and only for the projects that list it. A service gets no person's rows unless a table's own rules allow it. [Database's own test](https://github.com/GoreeCloud/database/blob/main/scripts/identity-test.sh) runs its API with records from this generator against upstream Keycloak 26.8.4. The [installer's rehearsal](../deploy/rehearse.py) registers the API and one test program, `database-check`, with the engine built here.

GoreeCloud Database's administration has a service name of its own, so that a token for one never works at the other. `databaseadmin-api` receives `databaseadmin.projects.read` and `databaseadmin.projects.write`, approved by the founder on December 23, 2026. Both always need introspection. Only people whom the founder named may use them, through one named app, and a change also needs a sign-in within the last five minutes. A service account is refused. The [design](https://github.com/GoreeCloud/database/blob/main/docs/ADMIN-API.md) keeps every action that could reach stored data off this service.

GoreeCloud DAV owns one, approved by the founder on December 24, 2026 and received by `dav-api`: `dav.devices.manage`. Calendar and contacts apps can only send a name and a password, so DAV gives each device a password of its own. This scope lets a person list, create and withdraw the device passwords of their own account, and nothing else: it opens no calendar or contact. It always needs introspection. Creating one also needs a sign-in within the last five minutes, because it lasts longer than the sign-in. Withdrawing one does not, so that a lost phone can be shut out quickly. Only people whom an administrator linked to an account in DAV may use it. A service account is refused. The app list of the installation package holds DAV's server and its phone app, GoreeCloud DAV Connect. Since January 1, 2027 it also holds the web app GoreeCloud Contacts, which has a key of its own and uses the permission to make one password for itself.

DAV's administration has a second one, approved by the founder on December 26, 2026 and also received by `dav-api`: `dav.server.manage`. It lets the person who runs the server decide who may open which calendar, and look after people and their devices. It always needs introspection, and a change needs a recent sign-in. Only the page `dav-admin`, which has a key of its own, may use it, and only for people whom DAV's own settings name. A service account is refused. It is an app of its own in the list, because people open it in a browser and DAV Connect on a phone.

GoreeCloud AI owns two, approved by the founder on December 26, 2026 and received by `ai-api`: `ai.data.read` and `ai.data.write`. They let a person read and change what they keep in GoreeCloud AI: chats, projects, files, agents, tasks, tools and settings. Each person reaches only their own. Both always need introspection, so a sign-out counts for the next request. Only the phone app `ai-android` may use them, and a service account is refused.

GoreeCloud Tasks owns two, approved by the founder on January 2, 2027 and received by `tasks-api`: `tasks.items.read` and `tasks.items.write`. They let a person read and change their own tasks. Both always need introspection, so a sign-out counts for the next request. Only the phone app `tasks-android`, which is not built yet, may ask for them. A service account and a call for somebody else are refused.

Mesh's entrance for GoreeCloud AI owns one, `aimesh.tools.read`, approved by the founder on December 27, 2026 and received by `aimesh-api`. It lets the one person whom Mesh names look things up and change nothing. Only `aimesh-android` may ask for it. It is the same app on the phone with a second sign-in, so that neither token opens the other service.

`tools/ai_accounts_fixture.py` runs GoreeCloud AI's own server at a pinned revision, with the reviewed record of the phone app. A chat saved on one phone is there on a second one and invisible to everyone else. An unapproved app, a program, and every token that is not a person's token for these rights is refused. A sign-out, a revoked token or a disabled account stops the next request. If Identity does not know the server's key, nobody gets in and nothing changes.

GoreeCloud Support owns five, approved by the founder on December 27, 2026 and received by `support-api`. Reports are personal, so all of them always need introspection.

| Scope | What it opens |
| --- | --- |
| `support.tickets.read`, `support.tickets.write` | A person's own reports and tickets, in any app with a Support section |
| `support.reports.create` | A service without a person reports problems of the one product that Support lists for it, and nothing else |
| `support.desk.read`, `support.desk.write` | Support Desk. Only its own app can ask for them, and Support itself decides who is a helper or an administrator, and for which products |

`tools/support_fixture.py` runs Support's own server at a pinned revision, with a PostgreSQL that belongs to the check alone. Two people send reports under the same request number and see only their own. A person is refused at the desk, a helper sees one product and never a security report, and a service account can only report. A revoked token, a sign-out, a disabled account or a disabled app stops the next call. If Identity does not know Support's key, nobody gets in and nothing changes.

New scopes are proposed by the service that owns the resource and approved by the founder with the client registration. A scope is always optional on a client, so an ordinary sign-in reaches no service.

## Registering a service and its callers

The generator prints review records. It contacts no server, contains no secret and leaves clients disabled:

```sh
python3 integrations/oidc/service_access.py api --service mesh
python3 integrations/oidc/service_access.py api --service mesh --forwards wardveil.status.read
python3 integrations/oidc/service_access.py scope --scope mesh.status.read
python3 integrations/oidc/service_access.py person-client --client-id mesh-desktop --kind native --redirect-uri http://127.0.0.1:18772/callback --scope mesh.status.read
python3 integrations/oidc/service_access.py service-client --client-id relay-worker --scope mesh.status.read
```

**Showing whose account is open.** An app on a shared device can ask for the person's account name with `person-client --account-name`. Only the app's own ID token then carries it, as `preferred_username`. The access token does not. **A service that checks tokens online still learns it:** the engine's answer to an introspection names the account as `username`. Support uses it to show who wrote. It is for display and never identifies anyone: use `iss` and `sub`.

Create the API and scope first, then the callers. A service that forwards calls comes after the owner's API and scope. Three engine behaviors need attention:

- **Token type.** The engine uses the older `JWT` header by default. The generator turns on `at+jwt` for each client. A client registered by hand without it is refused.
- **Caller network address.** The engine's built-in `service_account` scope writes the caller's host name and IP address into every service token. Remove its two mappers, `clientHost` and `clientAddress`, once per realm. Removing the scope from one client is not enough, because the engine attaches it again on the next client update.
- **Audience.** The engine's standard way to request an audience (RFC 8707) is still experimental in this version. This profile attaches the audience to the scope instead.

Without `--public-keys`, the generated records use a shared secret. Prefer a key.

## Signing in with a key

A service must prove who it is when it asks Identity for a token, checks one or exchanges one. With a shared secret, Identity and the service hold the same password, and the service sends it each time. With a key, Identity holds only the public half, so a copy of Identity's database cannot be used to sign in as the service. This is the standard `private_key_jwt` method ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)).

| Topic | Rule |
| --- | --- |
| Key | One P-256 key per service and Space, for ES256 only. Never shared between services. |
| Private half | Made on the machine that uses it, in a file that only the service's account can read. It never leaves that machine. |
| Registration | One public key, or two while a key is being replaced. Identity never fetches keys from an address. |
| Proof | A signed statement that names the service twice (`iss` and `sub`) and one issuer (`aud`). It has a random `jti` and lasts at most 60 seconds. |
| Use | Once. A new one is made for each request. |
| Shared secret | Refused for a client registered with a key, even if an old one is still stored. |

Make the key where the service runs. The command prints only the public half. Then register it:

```sh
cd integrations/oidc/accesstoken
go run ./cmd/client-key new --out /path/to/mesh-api.key > mesh-api.public.json
python3 ../service_access.py api --service mesh --public-keys mesh-api.public.json
```

An app that signs people in from its own server uses a key in the same way: `person-client --kind web --public-keys FILE`. It sends a new proof when it finishes a sign-in, renews access or revokes it. An app on a person's device cannot keep a key, so it stays a public client that relies on PKCE.

**To replace a key** without an interruption:

1. Make the new key. Register both with the output of `client-key public --key OLD --next NEW`.
2. Move the service to the new key and check that it works.
3. Register only the new key. The old one stops working at once.

**If a key may be stolen**, skip the overlap. Register only a new key, and accept a short interruption. Tokens already issued to the service keep working until they expire, unless they are checked online and revoked.

**What a key does not protect against.** Someone who controls the service's account can read the file and sign in as the service. Keep the file out of backups that others can read.

The engine remembers used proofs in memory. Whether one can be reused within its 60 seconds after the engine restarts, or on another member of a cluster, is not tested.

## Reference check and tests

`integrations/oidc/consumer-fixture/access-token.mjs` applies these rules with two maintained libraries, `jose` 6.3.1 and `oauth4webapi` 3.8.9. It is a reference, not a production SDK. A service in another language should use its own maintained library and pass the same refusal cases in `access-token.test.mjs`.

Go services share [one module](../integrations/oidc/accesstoken/README.md) for these checks. Its own tests use a stand-in for Identity.

`tools/signed_client_fixture.py` tests signing in with a key against the built engine. A service gets a token with its key, both directly and through `oauth4webapi`. The Go module then checks a token online, exchanges it and refuses it once revoked, all without a shared secret. Twenty-six wrong proofs are refused, such as a reused, expired or unsigned one, one made for another Space, and one signed by another client. The fixture also replaces a key without an interruption and disables a client.

`tools/access_token_fixture.py` runs the reference, Mesh's own Go verifier and Notify's own .NET verifier, the last two at pinned revisions, against the built engine, with both the embedded database and MariaDB. Each verifier gets two disposable Spaces with the same user and client names. It covers accepted person and service calls, each refusal above, revocation, a disabled client, logout, expiry, key rotation and failed introspection. Results for an exact revision are in its pull request and hosted run.

With Mesh's verifier, it also makes whole protected reads. A token from the engine is checked online, Mesh decides whether that caller may read that instance, and a confined worker reads the status of a pinned Wardveil process. Every refused caller is stopped before Wardveil is contacted. A token revoked while a read is running hides the answer. Wardveil checks only Mesh's own credential and makes no decision about the caller.

The fixture then repeats the read with exchanged tokens and a stand-in owner. The owner checks each token with the reference verifier and keeps its own list of callers, so it can refuse someone Mesh allows. If the original token is revoked, or the person signs out, while the owner is answering, Mesh hides the answer.

Last, a pinned Wardveil process takes the owner's place and decides from its own list. It serves a listed person and refuses a service account that Mesh allows.

In the Mesh runs, Mesh and Wardveil sign in with keys, one for each service in each Space, and have no shared secret. A key that Identity does not know counts as an outage, and Mesh cannot use its key to get a token of its own. The reference and Notify runs still use shared secrets.

One Mesh run asks for online checks as fast as it can. The busy caller is held back with `temporarily_unavailable`, another caller is still served, and the busy caller is checked afresh once the limit passes.

`tools/shield_choices_fixture.py` does the same for GoreeShield at a pinned revision. Two synthetic people in each of two disposable Spaces sign in and change their privacy choices. It shows that nobody can reach another person's choices, that read and write stay separate, and that a revoked token, a sign-out, a disabled account or a failed introspection stops the next call.

`tools/shield_sign_in_fixture.py` runs GoreeShield's own web server from the same revision. Synthetic people sign in through Identity's pages with a confidential web client. GoreeShield uses keys for both of its clients and no shared secret. The fixture covers renewal with single-use refresh tokens, sign-out, a different person taking over the same browser, a disabled account, keys that are not registered and replacing both keys.

`tools/open_sync_fixture.py` runs Open Sync's own gateway at a pinned revision. Synthetic people use several devices in one Space. It shows that one person's devices share changes and nobody else sees them, that a valid sign-in is refused on a wrong, unknown or removed device, and that read and write stay separate. A revoked token, a sign-out, a disabled account or app, or a withdrawn signing key stops the next call. Open Sync has no shared secret, and a key that Identity does not know refuses every call.

It then runs the program a family would use: Open Sync's launcher, gateway program and operator commands with a disposable PostgreSQL, over the HTTP interface that devices use. Every value is locked on the device with Open Sync's own library and a sync code for each person; the server refuses anything else, and nothing readable is found in its database. One command approves a device while the program runs, and removing one ends the program and keeps that device out after the restart. If Identity does not know the program's key, nobody gets in. Each change of the approved devices needs a sign-in of the operator, and a lock-out lasts until the operator ends it. One device is approved the way a person does it: with Open Sync's own page, this engine's sign-in page and a new browser. Open Sync then ends that session. A person who withdrew consent deletes what the server still holds for one app; another person's data stays. After a withdrawal that is 30 days old the program deletes the data by itself, with a sign-in of its own; after 29 days it does not. The fixture moves the date in GoreeShield's stored choice. GoreeShield's own Privacy Center runs beside it: nothing syncs until a person signs in there and agrees, a withdrawal stops the next request, and everyone is refused while GoreeShield is down.

`tools/dav_devices_fixture.py` runs DAV's own server at a pinned revision. Synthetic people sign in, make a password for a device and use a calendar with it. Each person sees and withdraws only their own. Someone without an account in DAV is refused, and so is every token that is not a person's token for this scope. A revoked token, a sign-out or a disabled account stops the next call. If Identity does not know DAV's key, nobody can manage devices, while calendars keep working. One limit is by design: a device password belongs to DAV, so it still works after the person's account here was disabled. DAV's administrator withdraws it there. The phone app is registered from the same reviewed record as on a real server: it learns the person's name and email address for itself, passes none of that to DAV, and cannot ask for another permission or a long sign-in.

## Not covered yet

- Any real issuer, client, credential or consumer. Mesh has a tested development verifier, but no running Mesh service uses it.
- Tokens bound to one device or connection (DPoP or mutual TLS), and calls through more than one intermediary.
- Any owner that uses exchanged tokens. Mesh and Wardveil use them in tests only.
- Verifiers in languages other than JavaScript, Go, C# and Rust, load behavior, and revocation across a cluster.

This profile adds no runtime code to the engine. Roll it back by reverting the change.
