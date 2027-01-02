# GoreeCloud Identity — features

| Document control | Value |
| --- | --- |
| Internal document revision | rev.12 |
| External document version | 0.1 (development draft) |
| Last edited | 2027-01-01T20:14:03+00:00 |
| Status | Development candidate; not release-qualified |
| Owning source | GoreeCloud/identity/docs/FEATURES.md |

Exact development revision `e9725a4497e40b72ec43640dd2d3105500507ab4` passed both mandatory hosted checks in [run 49119298683](https://github.com/GoreeCloud/identity/actions/runs/49119298683), including embedded and MariaDB authentication, consumer OIDC sessions, Chromium and distribution qualification. This is historical exact-revision evidence, not proof that a later documentation or source commit has passed CI.

| Capability | Development evidence / boundary |
| --- | --- |
| Independent Keycloak-derived server | Hosted Linux JDK 21 build; backend-focused source import |
| Account and administration console exclusion | Distribution and route denial checked; REST interfaces retained |
| OIDC discovery, native S256 code flow and account REST | Disposable TLS runtime; wrong verifier/code replay and unauthorized API denial |
| Session monitoring iframe | Secure-context native digest and initialized origin/client checks; local VM regression and packaged tests |
| Refresh rotation and online token revocation | Disposable realm, replay denial, RFC 7009 and administrative logout |
| Embedded and MariaDB persistence | Hosted isolated database tests and MariaDB restart evidence |
| Sign In with Identity SSO | Native and confidential web fixtures; shared login, signed tokens and client isolation |
| Access with an end | The owner gives an app until a certain moment. The engine itself refuses everything after that second; the person sees the days that are left, and a page afterwards; the administrator is asked before it ends; see [Until a certain moment](../deploy/README.md#until-a-certain-moment) |
| What an app knows | My account shows for each app what it learns, what it never learns and what it may do, in the lines of the print; a person signs out of one app everywhere, or gives it up alone; only an administrator gives it back; see [My account](../deploy/README.md#my-account) |
| Client registration and disablement | Offline disabled generator, isolated activation/readback, privilege and minimal disclosure tests |
| Centralized logout | RP-initiated logout, exact redirect and online session/token denial; not instant offline JWT revocation |
| GC UI web sign-in control | Reusable form, pinned UI source, local and hosted Chromium checks; not full native/visual/accessibility acceptance |
| Maintained-library consumer sign-in | Disposable HTTPS relying party; independent subjects, cookies, CSRF/state and replay denial |
| Application-local sign-out and SSO re-entry | Server-side session deletion, stale-cookie rejection and unaffected other account |
| Explicit fresh authentication and failed sign-in recovery | Passed in both database fixtures at the exact qualified baseline. |
| Access-token profile for services | Approved rules, offline registration generator, reference check, and an engine fixture that also tests Mesh's, Notify's and Open Sync's verifiers; see [Access tokens for services](SERVICE-ACCESS-TOKENS.md); no real service uses it |
| Account security | Approved rules for passkeys, recovery codes, lockout and starting an account over; offline generator; tested in Chromium with a simulated passkey device; see [Account security](ACCOUNT-SECURITY.md); no Space uses them |
| My account | People change their password, add and remove passkeys, make new codes, sign out other devices and open their apps; removing a passkey needs a recent sign-in and never the last way in; rehearsed with made-up people; see [Run Identity on your own server](../deploy/README.md) |
| Access per person | The owner chooses who may use Notify, GoreeCloud AI, GoreeShield and Work. Identity itself refuses everybody else at the sign-in, the renewal and the check of a token. Somebody without the app sees a page that says so and whom to ask. An older installation keeps its people and can go back; see [An app for the people you choose](../deploy/README.md#an-app-for-the-people-you-choose) |
| Profile photo | A person places, turns, changes and removes the own photo; the server draws it anew without hidden details; only that person gets it for now; in backups; rehearsed with made-up people |
| Identity's own movements | After signing in, the print lights up and closes into a ring around the person's picture; after signing out, its lines go to rest. In My account and the Android app. Once each, without holding anything up, and still when a device asks for less movement; compared with the approved preview picture by picture; rehearsed |
| The app that opens | After a press on the passkey button, the print lights up while the device waits for a finger, and closes around the icon of the app that opens once the passkey is accepted. With a password it only lights up, because that can be wrong. It stops and delays no sign-in; a tap brings the page back, and so does a passkey that never answers, with the reason; still when a device asks for less movement; compared with the approved preview picture by picture; rehearsed |
| Identity Admin's own movements | Somebody who was added comes through the doorway of the icon; after Protect the account, the stranger leaves and the doorway closes. Once each, on a page that is complete from the start; still when a device asks for less movement; compared with the approved preview picture by picture; rehearsed |
| GoreeCloud Labs | A page in the settings of My account, Identity Admin and the Android app for ideas that somebody can try before they are finished. Nothing to try yet, and the page says so. Each idea will be off until the person turns it on, all of them go off in one step, and the choices stay in that browser or phone. Not built: offering an idea to other people, which comes with the first one that affects them; tested with invented ideas |
| Setup and tips | A welcome, an end and a way back in at a person's first sign-in; a short setup for a new administrator; `identity.py setup` in the terminal; three tips each in My account and the admin app; all can be skipped where nothing protects the account, and shown again; rehearsed with made-up people; see [Run Identity on your own server](../deploy/README.md) |
| App for Android | In development, see [ANDROID.md](ANDROID.md): how the account is protected, signed-in devices and changes, "It was me" or "Not me", alerts and three widgets; not released |
| Installation for one server | Sign-in from anywhere without a VPN, private administration, limited password tries, no administrator password, account commands, backup and restore; a separate way in for services on the same machine; rehearsed with the real host name on disposable machines; see [Run Identity on your own server](../deploy/README.md); not deployed |
| SAML and federation | Imported engine capabilities; not independently product-qualified |
| Actual app integration, production session store, native UI and MIPS | Not accepted; qualification fixtures must not be deployed |
| License and security evidence | Historical baseline: seven reviewed notices, 509 matching archive files, 993 SBOM components, zero reported vulnerabilities; not full redistribution or security clearance |

The browser vendor build removes React and React DOM; retained login assets and executable boundaries are checked by the distribution tests. The [integration contract](SIGN-IN-WITH-IDENTITY.md) contains detailed test scope, dependencies, failures, and remediations. The [roadmap](ROADMAP.md) lists outstanding adoption and release gates. No Stable or Anchor status is asserted.
