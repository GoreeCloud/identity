# Sign-in gate

Signs people in with GoreeCloud Identity for an app that cannot do it itself. The web server asks the gate before each request who is signed in, and tells the app. GoreeCloud Search is the first app behind it.

- **One gate for one app.** Each has its own key and its own record in Identity.
- **The app learns one thing:** the fixed ID of the account, in the header `X-GoreeCloud-Account`. Without a sign-in, the header is missing. The app decides what such a visitor sees and who may use it.
- **People who are signed in at Identity go straight on.** A browser that opens a page is sent there once and comes back at once. If nobody is signed in there, the app shows its own page, and the gate does not look again for a minute.
- **Tokens stay with the gate.** The browser holds only an unreadable cookie for this one address. After a restart, people are signed in again without noticing.
- **Identity is asked again every 5 minutes.** An account that is blocked or signed out elsewhere stops working here within that time. If Identity does not answer then, nobody gets in.
- **A session ends** after 30 minutes without use and after 8 hours at most. If the person is still signed in at Identity, the next page opens anyway. An app can have longer sign-ins instead, see below.
- **It writes no log** about people, addresses or what they asked for.

## Sign-ins that last for days

An app can keep a browser signed in for 1 to 30 days, however long the sign-in at Identity lasts. That is a reviewed setting of the app, `days` in [`deploy/apps.json`](../deploy/apps.json), and the gate gets the same number with `--days`. GoreeCloud Search has 14.

- **The days count from the sign-in.** Using the app adds none. Identity and the gate both enforce the end.
- **Identity still decides every 5 minutes.** Blocking the account, `remove-device`, or ending the sign-in in My account stops it here within that time.
- **Signing out in the app ends it.** Signing out of Identity in the same browser does not, because this sign-in stands on its own.
- **A restart signs nobody out.** The gate keeps these sessions in one file, in a folder that belongs to its user alone. It holds the ID of each account and the times. What Identity accepts is sealed with AES-GCM, with a key made by HKDF from the browser's own cookie, which the server does not have. So a copy of the file opens nothing.
- **A damaged file** only means that everybody signs in again.

**Use this only for an app whose people protect their devices.** Whoever holds an unlocked browser can use the app until the days are over or somebody ends the sign-in.

## Addresses

They belong to the gate on the app's own host name.

| Address | What it does |
| --- | --- |
| `/sign-in/start?to=/path` | Signs in, then opens that page of the app. Link the app's button to it |
| `/sign-in/out` | Signs out of the app and of Identity. Only a link on the app's own pages works |
| `/sign-in/callback`, `/sign-in/left` | Where Identity leads back to |
| `/sign-in/check` | For the web server only |

## Set up

1. Add the app to [`deploy/apps.json`](../deploy/apps.json) with the kind `gate`. That is a reviewed change.
2. Make a key and connect the app:

   ```sh
   client-key new --out client.key > keys/search-web.json    # cmd/client-key in integrations/oidc/accesstoken
   python3 identity.py connect search --host search.example.org --keys keys --yes
   ```

3. Build and start the gate with [`compose.yaml`](compose.yaml). The folder of the socket must belong to that user alone:

   ```sh
   CGO_ENABLED=0 go build -trimpath -o gate . && docker build --tag goreecloud-gate:VERSION .
   docker compose --env-file search.env up --detach --wait
   ```

4. Put it in front of the app. An example for Caddy, with the app on a file socket too:

   ```caddyfile
   search.example.org {
       log_skip
       route {
           # Nobody may claim to be signed in.
           request_header -X-GoreeCloud-*
           respond /sign-in/check 404
           handle /sign-in/* {
               reverse_proxy unix//run/gate/search-web.sock
           }
           forward_auth unix//run/gate/search-web.sock {
               uri /sign-in/check
               copy_headers X-GoreeCloud-Account
           }
           reverse_proxy unix//run/search/search.sock
       }
   }
   ```

**The app must not be reachable in any other way.** Whoever can reach it directly could send the header.

## Tested

`go test ./...` uses a stand-in for Identity: answers for another app, browser, attempt or person, used and old answers, twenty requests at once during a renewal, an account that ends, Identity away, addresses that lead elsewhere, and signing out from another website. For sign-ins of several days: their end, restarts, a changed, stolen, old or damaged file, a full disk, and a session that ended while it was being renewed.
