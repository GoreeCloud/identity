# Run Identity on your own server

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| External document version | 0.1 (development draft) |
| Last edited | 2026-12-23T07:00:00+00:00 |
| Status | Rehearsed only on disposable machines with made-up people; not deployed; not a release |
| Owning source | GoreeCloud/identity/deploy/README.md |

This package installs Identity for a family on one Linux machine and looks after its accounts. It applies the approved [account security](../docs/ACCOUNT-SECURITY.md) rules. The founder approved GoreeCloud's permanent address, `identity.goreecloud.com`, on December 23, 2026.

**Deploying it needs its own approval.** Never push the image or share the built server: the [rights review](../docs/DISTRIBUTION-RIGHTS.md) is still open.

## What runs where

| Part | How it runs |
| --- | --- |
| Identity | Container without a published port, read-only, no internet access |
| MariaDB 11.8 | Container on a private network that only Identity shares |
| Your web server | Yours already. It holds the certificate and passes on only what signing in needs |

- **Only the family network can reach it.** Everyone else gets an empty "not found" answer. That also keeps strangers from pausing someone's account with wrong passwords.
- **Nobody can reach administration through the web server.** It works only on the machine itself.
- **There is no administrator account or password.** `identity.py` signs in with a key in a private file. That key can look after people. It cannot change the account rules, add an app or give itself more rights.
- **Whoever controls the server's account controls Identity.** Protect that login accordingly.

## Install

You need Linux with Python 3.11 or newer, Docker Compose, the built server ZIP, and the built `client-key` program.

```sh
python3 deploy/identity.py install --host identity.example.org --family-network 192.0.2.0/24 \
  --identity-zip SERVER.zip --client-key CLIENT-KEY
```

`install` starts nothing. **Choose the host name for good.** Changing it later makes every passkey useless.

Then, in this order:

1. Run `python3 ~/.local/share/goreecloud/identity/identity.py start`. All later commands use this copy too.
2. Connect the web server's container to the network `goreecloud-identity-ingress`.
3. Add the generated `identity.caddy` to the web server's Caddyfile, check the file, and reload it.
4. Make the host name lead to the server's family network address on every family device.
5. Run `check`.

## Everyday commands

| Command | What it does |
| --- | --- |
| `check` | Compares the running settings with the approved rules and lists apps and the last backup |
| `add NAME EMAIL FIRST LAST` | Creates an account and leaves a temporary password in a private file |
| `people` | Lists accounts, their passkeys and the number of unused recovery codes |
| `remove-device NAME DEVICE` | Removes a lost device's passkey and signs the person out everywhere |
| `unpause NAME` | Ends the pause after wrong passwords |
| `start-over NAME` | For someone who lost everything. First make sure that you are talking to the right person |
| `backup` | Saves the accounts and the machine's key. Keeps the last 14 |
| `new-key` | Replaces the machine's key, also when it is lost |
| `stop` / `start` | Stops and starts without losing anything |

People need no app for this. They open the host name to set up their account, and `/add-device` on it to add a passkey on another device.

## Back up and restore

`backup` writes to `~/.local/share/goreecloud/identity-backups`. **Those files can open every account. Copy them only into encrypted backups.** Nothing schedules or copies them yet.

To restore, install again with the same host name, then run `restore FOLDER` instead of `start`. It refuses to touch an installation that already has accounts. Afterwards everyone signs in again. **Repeat every `remove-device` and `start-over` made since that backup**, because the old passkeys are back.

To upgrade, run `backup`, `remove --confirm HOST`, `install` with the new ZIP, and `restore`. To go back, do the same with the old ZIP and the same backup. Keep the old ZIP until you are sure. The web server can stay connected. People cannot sign in for a few minutes.

## Rehearse

`rehearse.py` runs only on a hosted GitHub runner. It uses the real host name, the web server version that GoreeCloud runs, and Chromium with a simulated passkey device. The name leads to the test machine only for that test. It covers every command above, attempts to reach administration, changed rules, crashes, a restart of Docker, and a total loss followed by a restore.

## Not covered yet

- **Real devices** and a public certificate. The rehearsal uses its own certificate authority.
- **An upgrade to a different version.** Only the steps were rehearsed, with one version.
- **Apps and other services.** Adding an app needs a separate, reviewed step. A service on the same server cannot reach Identity through the web server yet.
- **Database crashes.** Identity recovers by itself, but visitors may see an error page for up to about 20 seconds.
- **Limiting requests.** Someone on the family network can still pause an account with wrong passwords.
- **Temporary passwords do not expire.** Hand them over soon.
- **A page to manage your own passkeys.** Only the server's owner can remove one.
