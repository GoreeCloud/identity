# Run Identity on your own server

| Document control | Value |
| --- | --- |
| Internal document revision | rev.14 |
| External document version | 0.1 (development draft) |
| Last edited | 2027-01-02T12:50:20+00:00 |
| Status | Rehearsed only on disposable machines with made-up people; not deployed; not a release |
| Owning source | GoreeCloud/identity/deploy/README.md |

This package installs Identity for a family on one Linux machine and looks after its accounts. It applies the approved [account security](../docs/ACCOUNT-SECURITY.md) rules. The founder approved GoreeCloud's permanent address, `identity.goreecloud.com`, on December 23, 2026.

**Your family needs no VPN or extra app.** They sign in from any device with internet access. Only administration stays private.

**Deploying it needs its own approval.** Never push the image or share the built server: the [rights review](../docs/DISTRIBUTION-RIGHTS.md) is still open.

## What runs where

| Part | How it runs |
| --- | --- |
| Identity | Container without a published port, read-only, no internet access |
| MariaDB 11.8 | Container on a private network that only Identity shares |
| Entrance | Small container in front of Identity. It passes on only what signing in needs, limits password tries, and serves the page My account |
| Services on this machine | Apps in containers that check tokens. They join a private network of their own, and can only ask for tokens and about them |
| Your web server | Yours already. It is open to the internet, holds the certificate and reaches only the entrance |

- **Anyone can open the sign-in page and the empty page My account, but nothing else.** Accounts exist only if you create them.
- **Nobody can reach administration from the internet.** It works only on the machine itself. The web server and the entrance each check this.
- **One internet address gets 8 password tries, then one more every 10 minutes.** Passkeys are not limited this way. Ten wrong passwords pause an account, so one stranger cannot do that quickly.
- **The entrance keeps no names, passwords or addresses in its log.** It remembers addresses only in memory, to count tries.
- **There is no administrator account or password.** `identity.py` signs in with a key in a private file. That key can look after people. It cannot change the account rules, add an app or give itself more rights.
- **Whoever controls the server's account controls Identity.** Protect that login accordingly.

## How the pages look

The sign-in and set-up pages have Identity's own look, based on its official icon. They put the passkey first, use plain words, follow the device's light or dark setting, and work with a keyboard and on small screens. They load nothing from another site.

While the device waits for a finger, the print on the sign-in page lights up, and then closes around the icon of the app that opens. `identity.py install` tells the page which apps there are, from `apps.json`. A new app needs an icon in `entrance/page/icons/`. The movement only watches the page: signing in works the same without it.

The files are in `theme/`. **They change how pages look, never how signing in works.** Thirteen kinds of changed settings, the look included, show up in `check`. The pages are adapted from the engine's own (Apache-2.0). `tools/check-source.py` fails when an engine update changes one of those, so that somebody compares them first.

## Install

You need Linux with Python 3.11 or newer, Docker Compose, the built server ZIP, and the built `client-key` and `entrance` programs. The web server must see the real address of each visitor.

**With questions, step by step:**

```sh
python3 deploy/identity.py setup
```

`setup` checks the machine, asks for the address, installs, makes your own account, and shows what the web server needs. Stop it at any time with Ctrl+C; the next `setup` looks at the machine and goes on there. Nothing is open to the internet before its last step. `setup --again` shows it once more, and `setup --no-tips` ends the short tips after a few commands. Scripts never get tips.

**Without questions**, the same in single commands:

```sh
python3 deploy/identity.py install --host identity.example.org \
  --identity-zip SERVER.zip --client-key CLIENT-KEY --entrance ENTRANCE
```

`install` starts nothing. **Choose the host name for good.** Changing it later makes every passkey useless.

Then, in this order:

1. Run `python3 ~/.local/share/goreecloud/identity/identity.py start`. All later commands use this copy too.
2. Connect the web server's container to the network `goreecloud-identity-ingress`, and to `goreecloud-identity-services` under Identity's own name:

   ```sh
   docker network connect goreecloud-identity-ingress WEB-SERVER
   docker network connect --alias identity.example.org goreecloud-identity-services WEB-SERVER
   ```

3. Run `check`, make a first `backup`, and store it in an encrypted place.
4. Make the host name lead to the server's public address.
5. Add the generated `identity.caddy` to the web server's Caddyfile, check the file, and reload it. **This opens the sign-in page to the internet.**

## Everyday commands

| Command | What it does |
| --- | --- |
| `check` | Compares the running settings with the approved rules and lists apps and the last backup |
| `update-rules` | After an upgrade, brings the running settings up to the approved rules. Restarts Identity for about a minute |
| `add NAME EMAIL FIRST LAST` | Creates an account and leaves a temporary password in a private file. **It ends after 3 days if nobody uses it** |
| `expire` | Ends unused first passwords. It runs every hour by itself. `--days 0` ends all of them now, for example when one was sent to the wrong person |
| `admin HOST --network NETWORK` | Switches the admin app on. `admin none` switches it off. Restarts Identity for about a minute |
| `administrator NAME` | Lets a person open the admin app. `--remove` ends that |
| `admin-phone FINGERPRINT` | Lets the admin app of the phone sign in with a passkey. `admin-phone none` ends that. Restarts Identity for about a minute |
| `restrict APP` | Makes an app that was open to everybody one for the people you choose. `--undo` opens it again. Restarts Identity for about a minute |
| `people` | Lists accounts, their passkeys and the number of unused recovery codes |
| `remove-device NAME DEVICE` | Removes a lost device's passkey and signs the person out everywhere |
| `unpause NAME` | Ends the pause after wrong passwords |
| `start-over NAME` | For someone who lost everything, or whose first password has ended. First make sure that you are talking to the right person |
| `backup` | Saves the accounts and the machine's key. Keeps the last 14 |
| `contact EMAIL` | Sets who gets a problem report from My account. `none` for nobody |
| `new-key` | Replaces the machine's key, also when it is lost |
| `stop` / `start` | Stops and starts without losing anything |

People need no app for this. They open the host name to set up their account, and `/account/` on it for everything afterwards.

## The first sign-in

A new person sees a welcome, then three steps: a password, a passkey, recovery codes. **The lines of the print light up for what already protects the account**, by the same rule as in My account, and the words say the same.

- **After a break** the page says how much is left and goes on there. Only the browser tab remembers that somebody is in the middle of it.
- **At the end** My account shows that everything is ready and opens the app the person came from. The entrance does that only for Identity's own page and for apps in its list. An app on a phone waits for its own answer and gets it directly.
- Without JavaScript, the steps show without the welcome.

## My account

Every person looks after their own account at `/account/`. **"One you. Every app."**

| There a person can | How it is protected |
| --- | --- |
| See passkeys, the number of recovery codes left, signed-in devices and own apps | Only with the person's own sign-in. The page keeps it in memory for 5 minutes at a time |
| Change the password, add a passkey, make new recovery codes | On Identity's own pages, with a recent sign-in |
| Sign out one other device, or all of them | Works for the person's own devices only |
| See what each app learns and may do | The page says what the approved record says. A test compares the two |
| Sign out of one app on every device | Nothing else is signed out |
| Give up an app | Only the own access, with a sign-in of the last 5 minutes. **Only an administrator can give it back.** Somebody who administers the app cannot give it up |
| Remove a passkey | Needs a sign-in of the last 5 minutes, signs out every other device, and **never removes the last way in** |

- **Three tips** show at the things that they explain, once nothing is missing any more. "No more tips" ends them. Settings, Support shows them again, and also the steps of the first sign-in. The browser remembers which tip came last, under a name that says nothing about the person.
- **Names and email addresses are shown, not changed.** That stays with you.
- **The engine's own account interface stays closed to the internet.** The entrance asks it on the person's behalf and passes on only what the page shows. Internet addresses are left out.
- **A person's own changes** (`/account/api/changes`) come from the record that the admin app keeps, and exist only while it is switched on. The record's container answers only the entrance's network, and only for a token that Identity accepts at that moment. The token says whose changes these are, so nobody can ask for somebody else's. Network addresses are left out.
- **"It was me" and "Not me":** a person is asked about new changes for 7 days, but not about the first day of a new account unless a new device was used. "Not me" needs a sign-in of the last 5 minutes. It removes the passkey if one was added, signs out every other device and phone, and the administrator has to look at the change again. Nobody can take it back.
- **A profile photo** (`/account/api/photo`) lies in `state/photos` under the person's permanent ID, readable only for the account that runs Identity. Only that person gets it, with a token that Identity accepts at that moment. The server takes one square JPEG of 512 by 512 pixels and at most 512 KB, and draws it anew. So the place where it was taken, other hidden details and files that only pretend to be a picture are gone. A backup holds the photos in `photos.tar`, and `restore` brings them back. A photo goes with its account, at the latest an hour later.
- **The phone app** signs in as `identity-android`, a record of its own beside My account's. It has no key, stays signed in, and its token may do exactly what My account's may. `update-rules` adds it to an older installation; `check` reports a change to it.
- **What an app knows:** the five lines of the print stand for photo, name, username, email address and password. Those that the app learns run on into its icon. An app behind the [sign-in gate](../gate/README.md) keeps its own sign-in for up to 8 hours, so the page offers no button for signing out of it and says so before somebody gives it up.
- **Giving up an app** goes through the record of changes, which takes the person's own role away and writes down who did it. So it exists only while the admin app is switched on, and the administrator sees it as new. What the person made in the app stays there.
- **The entrance refuses every other route to removing a sign-in method**, also for apps. An app may start only three extra steps at a sign-in: a new password, a new passkey or new codes.
- **An app appears only for people who may use it, or who have used it.** `connect` and `disconnect` keep the list up to date.
- `contact EMAIL` sets who gets a problem report. Only people with an account see that address. Without one, the page tells people to ask you. The report opens in the person's own mail app, and nothing is sent by itself.
- **The icon, the home-screen icons and `/favicon.ico` open without a sign-in**, so browsers and password managers find them. `/.well-known/change-password` leads to My account.

`check` compares My account's record with the approved one, and `update-rules` corrects it. **An installation from before this page needs `update-rules` once, and the newly generated `identity.caddy` in the web server.**

## The admin app

Look after people in the browser instead of on the command line. It is off until you switch it on:

```sh
identity.py admin identity-admin.example.org --network 100.64.0.0/10   # restarts Identity for about a minute
identity.py administrator NAME
```

Then make the name lead to this server on your private network, add the generated `identity-admin.caddy` to the web server's Caddyfile, check the file, and reload it.

- **The first time, it leads through a short setup:** who gets reports, the backup, the first person. Every step can be skipped. Three tips follow. The server keeps for each administrator that this was seen, so it does not begin again on another device. Settings, Support shows both again.
- **It never opens to the internet.** `admin` accepts only private networks. The web server and the app both check the visitor's address. Everybody else sees one page that says so.
- **Only administrators get in, and only with a passkey.** A password with a code is not enough. Only the command above makes somebody an administrator; the app cannot. Before each change it asks Identity again whether the sign-in, the role and the account still count.
- **Without a passkey on this device,** the app stays shut and says what to do: use the passkey on a phone, or add one here on Identity's own page. A new passkey alone opens nothing; it has to be used once. Nobody else learns whether an account has a passkey.
- **Heavy steps need the passkey again** if its last use was more than 10 minutes ago: adding a person, starting over, removing a passkey, changing apps, and changing who gets reports.
- **It is a container of its own**, with a key of its own that may look after people and nothing else. The browser gets no key and no token. For a backup, a new check or a new address for reports it leaves a wish in a folder, and `identity.py wishes` on the machine does it. That command knows only these three.
- **It writes down every change to an account:** name, username, email address, password, passkeys, recovery codes, apps. It compares Identity's own events with the accounts themselves once a minute. So a change without an event is still found, and is marked. If the record cannot be written, the app changes nothing.
- **Changes are kept for one year, network addresses for 30 days.** The device comes from the entrance, which remembers it for a day by the number of the sign-in alone. It is what the browser says about itself, and can be made up.
- **"This was not Sam"** ends every sign-in and every way in, takes a changed name or address back, and shows a new first password once. It is stored nowhere.

`identity.py admin none` switches it off. The record of changes stays.

### The admin app on a phone

[Identity Admin for Android](../docs/ANDROID-ADMIN.md) does the same without a browser. It is off until you switch it on with the SHA-256 fingerprint of the key that signed the app:

```sh
apksigner verify --print-certs Identity-Admin.apk        # shows the fingerprint
identity.py admin-phone FINGERPRINT                      # restarts Identity for about a minute
```

Then put the newly generated `identity.caddy` in the place of the earlier part in the web server, check the file, and reload it.

- **Use the fingerprint of an app that you built or that you trust.** An app signed with this key can ask Android for Identity's passkeys, though never without a finger, a face or a PIN.
- **Two things change.** Identity's address shows a public file, `/.well-known/assetlinks.json`, that names the app. And Identity accepts a passkey that was answered in this one app. Another app, another page and an answer without a finger are refused.
- `check` compares this setting with the live one, and shows the first 16 characters of the fingerprint.
- **Alerts and widgets** use a key that can only ask whether something is new. It opens nothing and changes nothing. The server keeps only its fingerprint, in `state/admin/watchers.json`.
- A lost phone: `remove-device` and `start-over` end its key for news, too.

## Connect a service on the same machine

This is for an app in a container that checks tokens with Identity, such as an API. Its registration is a separate, reviewed step.

Connect its container to `goreecloud-identity-services`. It then reaches Identity at the normal address, with the normal certificate, without using the internet.

- **It can only** read Identity's settings and signing keys, ask for tokens, ask about them, revoke them, and with a person's token ask who that is. It cannot open a sign-in page or administration.
- **It may ask 200 times a second**, and 1,000 times at once. Visitors keep their own, lower limit, and neither uses up the other's.
- **The web server decides by network.** That network has no published port and no internet access, so nobody outside can pretend to be a service.
- **Services on that network can reach each other's open ports, and every site on your web server.** Connect only services that you trust with that.
- A program that runs directly on the machine, not in a container, still uses the public address and a visitor's limit.

## An app that only programs use

GoreeCloud Database keeps the data of other apps. Nobody signs in to it, so it has no page and no place in My account.

```sh
python3 identity.py connect database --keys FOLDER --yes
```

- **The folder** holds the public halves of two keys, `database-api.json` and `database-check.json`. Make each with `client-key new --out FILE.key`, and keep the private half with the program that uses it.
- **`database-api`** is Database's own API. It can only ask whether a token is still valid, and never gets one.
- **`database-check`** is a test program. It may read and change rows only in the projects that Database's settings list for it.
- **Another program** needs a line in the reviewed list, `apps.json`. `check` reports any that is not there.

## GoreeCloud Notify

Notify registers itself, its phone app and its senders with its own installer. Identity never changes those records. `check` compares them with the reviewed list:

- **The phone app and the server part** must be exactly as reviewed.
- **A sender** is a program that may only send notifications. `check` names each one. A sender that may do anything else is reported as a problem.

## GoreeCloud DAV Connect

The phone app for calendars and contacts. A calendar app can only send a name and a password, so DAV gives each phone a password of its own. The person signs in here once to get it.

```sh
python3 identity.py connect dav --keys FOLDER --yes     # FOLDER holds dav-api.json, the public key of the DAV server
```

- **The phone app has no key and does not stay signed in.** It learns the person's name, account name and email address for its own settings page. The DAV server gets none of these from Identity.
- **The token** names only DAV, lasts 5 minutes, and allows only `dav.devices.manage`. DAV asks Identity about it each time.
- **An account here is not yet an account in DAV.** The person who runs DAV links the two with DAV's own admin tool.
- **After `disconnect`, phones keep syncing** with the passwords that they already have. End those in DAV.

## GoreeCloud DAV Admin

The page for the person who runs DAV. It is part of the DAV server, but it signs in with a key of its own, so it is an app of its own here. Connect GoreeCloud DAV Connect first, because that brings the server.

```sh
python3 identity.py connect dav-admin --host dav.example.org --keys FOLDER --yes     # FOLDER holds dav-admin.json, the public key of the page
```

- **The page learns** the person's name, account name and email address, to show whose account is open. The token has none of these.
- **The token** names only DAV, lasts 5 minutes, and allows only `dav.server.manage`. DAV asks Identity about it each time.
- **Being signed in is not enough.** DAV's own settings on the server name the administrators. Nobody can change that from the page or from here.
- **An address may have a port** from 1024 up, such as `dav.example.org:8443`, for a server that shares its name with others.

## GoreeCloud Contacts

The contacts app in a browser. People who keep contacts in DAV sign in here, and Contacts then makes a DAV password for itself. Connect GoreeCloud DAV Connect first, because that brings the server and the permission.

```sh
python3 identity.py connect contacts --host contacts.example.org --keys FOLDER --yes     # FOLDER holds contacts-web.json, the public key of the web app's server
```

- **Contacts learns** only which account signed in, as a number that stays the same. Name and email address are not given to it.
- **The token** names only DAV, lasts 5 minutes, and allows only `dav.devices.manage`. It opens no calendar and no contact.
- **DAV must allow it too.** Its settings name the apps that may bring such a token.
- **`disconnect contacts` leaves the permission in place,** because DAV Connect brings it and still uses it.

## GoreeCloud Work

Projects, work items and the people who work on them, in a browser. Work signs people in by itself, with a key of its own.

```sh
python3 identity.py connect work --host work.example.org --keys FOLDER --yes     # FOLDER holds work-web.json, the public key of Work's server
python3 identity.py allow casey work
```

- **Two doors.** Identity turns away everybody whom you did not allow. Work also lets in only people who have an account there, and its own guide says how to make one. `people --ids` shows the ID that it needs.
- **Work learns** only which account signed in, as a number that stays the same. It gets no name and no email address, and no service accepts its token.
- **Signing out of Identity does not end an open page in Work at once.** That session ends after 12 hours at the latest, or when Work stops letting the person in.

## GoreeCloud AI

A person's chats, projects, files, agents and tasks, kept on your own GoreeCloud AI server and the same on every phone.

```sh
python3 identity.py connect ai --keys FOLDER --yes     # FOLDER holds ai-api.json, the public key of the AI server
```

`python3 -m goreecloud_ai server … make-identity-key FILE` makes that key on the AI server and shows its public half.

- **The phone app has no key.** It learns the person's account name for its own pages. The AI server gets no name or address from Identity, only a number that stays the same.
- **The token** names only the AI server, lasts 5 minutes, and allows only `ai.data.read` and `ai.data.write`. The AI server asks Identity about it each time, so signing out works at once.
- **The phone app stays signed in** until it was not used for 30 days, or until the person ends it.
- **The package name is the one of the development app.** When the app gets its final name, this record changes with it.
- **After `disconnect`, what people saved stays on the AI server.** Remove it there.

### GoreeCloud AI at Mesh

The assistant can look things up through GoreeCloud Mesh. This is a record of its own, so a person can end it and keep the assistant.

```sh
python3 identity.py connect aimesh --keys FOLDER --yes     # FOLDER holds aimesh-api.json, the public key of Mesh's entrance for the app
```

- **It only reads.** The token names only that entrance, lasts 5 minutes, and allows only `aimesh.tools.read`. The entrance asks Identity about it each time.
- **One person.** Identity lets everyone with an account sign in. Mesh's own settings name the one person who gets an answer.
- **It shows the assistant's icon,** because the assistant is what the person allows here.

## An app for the people you choose

Some apps, such as GoreeCloud Drive, are not for everyone with an account. Identity puts the person's role in the token, and the app turns away everyone without one.

```sh
python3 identity.py connect drive --host drive.example.org --yes
python3 identity.py allow alex drive          # --admin also lets the person administer it
python3 identity.py allow alex drive --days 7 # only for a week from now
python3 identity.py disallow alex drive       # also signs the person out everywhere
python3 identity.py people                    # shows who may use what
```

- **Drive's page runs in the browser**, so it has no key. Only its own address may finish a sign-in or ask for a token.
- **Drive's phone app** has a record of its own, because it stays signed in until it was not used for 30 days. Its token is otherwise the same. The page in the browser cannot ask for that.
- **The token** names only Drive, lasts 5 minutes and holds the role. It holds no name or email address. Drive asks Identity for those over the network for services, which also shows whether the person is still signed in.
- **After `disallow`, an open page stops within 5 minutes.** The person's files stay in Drive.

### When the app itself cannot tell

Notify, GoreeCloud AI, GoreeShield and Work leave it to Identity who may use them. For these, Identity itself turns people away. Their record carries a mark, and without the role `identityUse` of exactly that app, Identity refuses the sign-in, a code from before, the renewal on a phone and a service's check of a token. An unknown mark, or a missing role, lets nobody in.

```sh
python3 identity.py restrict notify           # shows what would happen; --yes does it
python3 identity.py disallow casey notify
```

- **From an older installation:** these apps were open to everyone with an account, and `check` says so until you run `restrict` for each one. Until then Identity Admin shows "No" for them, although everyone still gets in. Who has an account at that moment keeps the app and stays signed in. A new person does not have it.
- **Somebody without the app** sees a page that says so, and whom to ask. Its button goes back to the app, which then hears only "access denied". What it shows is up to the app.
- **The way back** is `restrict notify --undo --yes`. It opens the app to everyone again and forgets who was chosen. Do this before you go back to an older Identity: an older one ignores the mark and lets everybody in. `check` notices that too.
- **Search, DAV Connect, DAV Admin and Mesh** keep lists of their own, and nothing changes for them. Contacts goes by the list of DAV.

### Until a certain moment

Identity Admin can give somebody an app for today, a week, 30 days or until a day and time that you choose. On the server, `allow NAME APP --days N` does the same.

- **The engine keeps the moment itself.** From that second on it refuses the sign-in, the renewal, each check of a token, and an app that asks who somebody is. Nothing else has to run for that. Within a minute or two the admin app also takes the role away, ends the app's sign-ins on every device and writes it into the record of changes. Every other app stays signed in.
- **The person sees it** in My account: the line into the app is cut into days, and the passed ones are dark. Afterwards, the sign-in page says that the time is over and whom to ask. Nothing that somebody made in the app is deleted.
- **In the last three days** Identity Admin asks whether you want to give one more week or let it end. It does not ask when the whole time was three days or less.
- **It is kept with the account,** in `access-ends`, as client, end and beginning. The person may read it, and only an administrator may change it. `update-rules` prepares an older installation for it, and `check` notices a change. What cannot be read counts as over.
- **Somebody who administers an app has it without an end,** so that it never has nobody.
- **An app behind the [sign-in gate](../gate/README.md)** keeps an open page for up to 8 hours after the end.
- **An older Identity ignores the end.** Before you go back to one, take the app from everybody whose time should not go on: `people` names them.

### Programs that use Drive

**Your own programs**, such as a backup or an assistant, can use Drive too, with a key instead of a person:

```sh
client-key new --out drive-programs.key > KEYS/drive-programs.json        # on the server
client-key new --out drive-home-server.key > KEYS/drive-home-server.json  # on your computer at home
python3 identity.py connect drive --host drive.example.org --keys KEYS --yes
python3 identity.py disconnect drive --program drive-programs --yes    # ends only that
```

- **There are two, each with a key and an account of its own** in Drive: "Drive Programs" for backups and assistants on the server, and "Home Server" for a computer at home that shows Drive as a folder. Each holds the role of an ordinary user and sees only what somebody opens for it there. Losing one machine means ending one of them; the other goes on.
- **KEYS holds only what you want to connect now.** A program that is connected already and has no file there stays as it is.
- **Nobody can sign in with it.** The private half of the key stays on the machine that uses it. A token lasts 5 minutes and cannot be renewed: the program signs in again.
- **The program asks for the scope `openid`.** Without it, Identity does not tell Drive whose token it is.
- **Connecting again** keeps the account. After `disconnect --program`, a new connection gets a new account, and it has to be let in again in Drive.
- `check` reports a program that holds another role or can do anything else.

Connect Drive's backend to `goreecloud-identity-services`, and set in its `.env`:

| Setting | Value |
| --- | --- |
| `DRIVE_OIDC_ISSUER` | `https://identity.example.org/realms/personal` |
| `DRIVE_OIDC_AUDIENCE` | `goreecloud-drive` |
| `DRIVE_OIDC_ROLE_CLAIM` | `roles` |
| `DRIVE_OIDC_WEB_SCOPES` | `openid` |
| `DRIVE_OIDC_ANDROID_CLIENT` | `drive-android` |
| `DRIVE_OIDC_ANDROID_SCOPES` | `openid,offline_access` |

**Drive knows a person by the ID that the sign-in service gives.** After a change from another service, everyone starts with an empty Drive, even with the same email address. The earlier accounts keep their files and open again if you change back. Move files before the change, or change while Drive is still empty.

## An app that cannot sign people in itself

The [sign-in gate](../gate/README.md) does it in front of such an app. GoreeCloud Search is the first. The gate has a key, and learns only the fixed ID of the account.

```sh
python3 identity.py connect search --host search.example.org --keys FOLDER --yes
python3 identity.py people --ids               # shows the ID that the app knows a person by
```

## An assistant that runs somewhere else

GoreeCloud Mesh is the first app of this kind: Claude uses it from its own servers. Such an assistant cannot sign in with a key, so it gets a shared secret. In return, everything else is narrow.

```sh
python3 identity.py connect mesh --yes        # writes the secret to a private file and says where
python3 identity.py people --ids              # the ID that Mesh's own settings need
python3 identity.py disconnect mesh --yes     # ends it, for everybody
```

- **Each person approves it first** on a page that says what the assistant may do. The approval is remembered until it is taken back.
- **Only one exact address** gets the answer of a sign-in, and the token is good for Mesh alone.
- **It stays signed in for 13 days,** however much it is used. Then the person signs in again. The Gateway's own limit is 14 days, so Identity always ends a sign-in first.
- **The token says whether a passkey or a recovery code was used.** Mesh refuses it otherwise. That includes the very first sign-in to an account, and a browser that was signed in before this version was installed: sign out there once, then connect.
- **A key for new tokens that is used twice ends that sign-in,** because somebody may have copied it.
- **Delete the file with the secret** as soon as the assistant and the Gateway have it. `connect` again writes the same secret again. For a new one, disconnect first.
- My account does not list Mesh yet, because Mesh has no approved icon.

After an upgrade from an earlier version, `update-rules` adds the step that notes the second factor.

## Back up and restore

`backup` writes to `~/.local/share/goreecloud/identity-backups`. **Those files can open every account. Copy them only into encrypted backups.** Nothing schedules or copies them yet.

To restore, install again with the same host name, then run `restore FOLDER` instead of `start`. It refuses to touch an installation that already has accounts. Afterwards everyone signs in again. **Repeat every `remove-device` and `start-over` made since that backup**, because the old passkeys are back.

To upgrade, run `backup --for-update`, `remove --confirm HOST`, `install` with the new ZIP, `restore`, and `update-rules`. Then see what `check` still asks for. To go back, do the same with the old ZIP and the same backup. Keep the old ZIP until you are sure. **`--for-update` stops Identity before it saves, so that nothing can change in between. Only a restore of exactly that backup, before Identity has run again, keeps phones and browsers signed in.** Every other restore signs everybody out, because sessions that ended after the backup must not come back. The web server can stay connected. People cannot sign in for a few minutes.

## Rehearse

`rehearse.py` runs only on a hosted GitHub runner. It uses the real host name, the web server version that GoreeCloud runs, and Chromium with a simulated passkey device. The name leads to the test machine only for that test. It covers every command above, attempts to reach administration, a stranger who guesses passwords, My account in someone else's hands, the admin app with a thief who has a password and a code, changed rules, crashes, a restart of Docker, a service that checks 100 tokens a second, and a total loss followed by a restore.

## When the phone closes the browser

Android may close a browser in the background, for example while its owner opens a password app. Cookies without a lifetime are then gone. The entrance therefore lets the two cookies of a sign-in that is under way live for 30 minutes, the time after which Identity forgets it anyway. The cookie that keeps a person signed in is unchanged, so after such a restart one tap on the passkey may be needed. **On a shared computer, finish or cancel a first sign-in before leaving:** within those 30 minutes, someone else could go on with it.

## When a passkey app does not answer

Some password apps save a new passkey but never tell the browser. The page would then wait in silence. After 12 seconds without an answer, while nothing else has the screen, it says so and offers another try. It cannot repair the app.

## Not covered yet

- **Real devices, screen readers** and a public certificate. The rehearsal uses its own certificate authority.
- **An upgrade to a different version.** Only the steps were rehearsed, with one version.
- **Apps.** Adding one needs a separate, reviewed step. Services on the same server were rehearsed with the machine's own key, not with a real app.
- **Database restarts or crashes.** Identity recovers by itself. Visitors may see an error page while the database starts again, usually for a few seconds. Whoever comes after that gets no error.
- **A patient or large attack.** Someone who knows a username can still pause that account now and then, passkey included: with patience from one address, or faster from many. The account stays safe, but its owner may have to wait up to 15 minutes. `unpause` ends it at once.
- **A household shares one internet address**, so everyone at home shares the 8 password tries. That matters mainly when several people set up their accounts on the same evening.
- **Machines without systemd**, or where this account may not keep timers running. There, `start` says so, and `expire` has to be run some other way.
