# Private trial: Mesh reads one status from Wardveil

This package installs, tests and removes a private trial on one Linux machine. It uses made-up accounts and runs for seven days. The founder approved the plan, including an exception to deploy Identity for this trial only. **It is not a release, and it must not be used with real accounts.**

| Part | How it runs |
| --- | --- |
| Identity, in production mode | Container on `127.0.0.1:18843`, read-only, no internet access |
| MariaDB 11.8 | Container on a private network, no port |
| Wardveil, with an empty journal | User service on `127.0.0.1:18845` |
| Mesh's `owner-read` | User service on a private socket |

Never push the image or share the built server. Identity's [rights review](../docs/DISTRIBUTION-RIGHTS.md) is still open.

## Use

`trial.py` needs only Python, Docker Compose, OpenSSL and user services that keep running after logout (`loginctl enable-linger`).

| Command | What it does |
| --- | --- |
| `install` | Copies checked files to `~/.local/share/goreecloud/mesh-trial`, builds the image and makes the keys. Starts nothing |
| `start` | Starts everything. The first time, it also creates the made-up accounts. `--watch` adds a read every 15 minutes |
| `check` | Runs every pass-or-fail test in the plan, including outages, crashes and a key change. `--expiry` adds a five-minute wait for a token to expire |
| `report` | Shows success rates, counting missed reads as failures, and searches the logs for names and secrets |
| `stop` | Stops everything and keeps the files |
| `remove` | Deletes the containers, image, services, keys, logs and files |

`install` needs five built parts: Identity's server ZIP, Mesh's `owner-read` program and `worker-recovery` folder, Wardveil, and `client-key`. Build each from the exact revision in the trial record.

**It stops by itself** if a refused person gets an answer, or if free memory or disk falls below the plan's limits.

## Rehearse

`rehearse.py` does a complete round twice on a disposable machine and checks that nothing is left behind. It refuses to run anywhere except a hosted GitHub runner. It restarts Docker and all user services, but it cannot restart the whole machine.

## Limits

- Both services run under one Linux account, so that account can read both keys.
- The administrator password for the trial's Identity stays in a private file, because the tests need it.
- Trial data is not backed up. To restore it, remove the trial and install it again.
