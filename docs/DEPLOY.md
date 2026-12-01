# Deploying to DigitalOcean App Platform

**This is how the reference provider (www.giveme.my) runs.** App Platform
builds the repo's [`Dockerfile`](../Dockerfile) from `main`, **only when the
owner approves a deploy**. The [App Platform deploy](../.github/workflows/deploy.yml)
workflow tests `main`, waits for that approval, then has App Platform build and
deploy it. See [Deploying](#deploying).

> **Merging to `main` ships nothing, once the live spec says so.** The app
> spec's `deploy_on_push: false` takes effect only when it is applied to the
> live app ([Turning off deploy on push](#turning-off-deploy-on-push)). Until
> then every push to `main` still deploys at once, with no approval and no CI
> gate. Read the live spec, not this file, to know which holds.
>
> **Applying any spec change also deploys.** `doctl apps update --spec`
> rebuilds the tip of `main`, approved or not, so apply spec changes only when
> `main` holds what you mean to ship.
>
> Blast radius is bounded: App Platform keeps the current deployment serving
> until the new one passes its `/healthz` check, so a container that fails to
> boot leaves production up rather than taking it down.

If you would rather deploy on hardware you control, see
[UBUNTU_DEPLOY.md](UBUNTU_DEPLOY.md).

**The checked-in [`.do/app.yaml`](../.do/app.yaml) is a bootstrap template,
not a mirror of the live app.** Its secrets are `REPLACE_WITH` placeholders,
so applying it over a running app overwrites the real `DJANGO_SECRET_KEY` and
signing keys. To change a live app, pull its spec, edit that, and apply it
back:

```bash
doctl apps spec get <app-id> > /tmp/live.yaml
$EDITOR /tmp/live.yaml
doctl apps update <app-id> --spec /tmp/live.yaml
```

The live spec is also the only reliable answer to "what branch does this
deploy from?" — read it there, or in the DO console under
App → Settings → App Spec, rather than trusting this repository.

For local development setup, see [README.md](../README.md). This file
is operator-facing.

## Deploying

A deploy is a run of the **App Platform deploy** workflow on `main`:

```bash
gh workflow run deploy.yml --ref main --repo logical-mechanism/Collateral-Provider
```

Or from GitHub: Actions → App Platform deploy → Run workflow, branch `main`.
GitHub then asks the `app-platform` environment's reviewer (the owner) to
approve. The run:

1. refuses any branch but `main`;
2. runs the Python test suite on `main`, and warns if the list of places
   answered 451 is more than 45 days old;
3. after approval, refuses if `main` has moved since the tests ran: App
   Platform builds the tip of `main`, not a chosen commit;
4. runs `doctl apps create-deployment <app> --wait`;
5. fails unless the deployment ends `ACTIVE` with the commit it tested. A
   failed deployment leaves the previous one serving.

### One-time setup

**Turning off deploy on push.** Pull the live spec, change only that field,
and apply it back. Applying the spec itself deploys the current `main`:

```bash
doctl apps spec get <app-id> > /tmp/live.yaml
cp /tmp/live.yaml /tmp/live.before.yaml
sed -i 's/deploy_on_push: true/deploy_on_push: false/' /tmp/live.yaml
diff /tmp/live.before.yaml /tmp/live.yaml   # exactly one line may change
doctl apps update <app-id> --spec /tmp/live.yaml
```

**The GitHub environment.** Create an environment named `app-platform` (Settings
→ Environments) with:

- **Required reviewers:** the owner. Leave *Prevent self-review* off, since the
  owner both starts and approves the run.
- **Deployment branches:** `main` only.
- **Secret `DIGITALOCEAN_ACCESS_TOKEN`:** a DigitalOcean API token that can
  read the app and create deployments. With custom scopes, give it the App
  Platform read and update scopes; whether those alone cover
  `create-deployment` is to confirm in the control panel.
- **Variable `DIGITALOCEAN_APP_ID`:** the app's id (`doctl apps list`).

Keep the token out of every other environment and out of repository secrets,
so only an approved run on `main` can use it.

## Prerequisites

- A DigitalOcean account with billing enabled.
- `doctl` installed and authenticated (`doctl auth init`).
- The repo's collateral signing keys (`payment.skey`, `payment.vkey`)
  on your local disk. They will be uploaded to DO's encrypted secret
  store; they will not enter the repo or the container image.
- A 50-character random string for `DJANGO_SECRET_KEY`. Easiest:
  ```bash
  python3 -c 'import secrets; print(secrets.token_urlsafe(50))'
  ```

## One-time setup

### 1. Create a gitignored local spec

Copy the checked-in template, restrict it, then replace every
`REPLACE_WITH_...` sentinel in the local copy with the real value:

```bash
cp .do/app.yaml .do/app.local.yaml
chmod 600 .do/app.local.yaml
```

| Field | What to paste |
| --- | --- |
| `PKH` | The PKH derived from your `payment.vkey` |
| `DJANGO_SECRET_KEY` | The 50-char random string from above |
| `SKEY_CONTENTS` | The bare `cborHex` string from `payment.skey` (for example, `5820...`), injected as a DO secret |
| `VKEY_CONTENTS` | The bare `cborHex` string from `payment.vkey`, injected as a DO secret |
| `PREPROD_TXID`, `PREPROD_TXIDX` | The collateral UTxO you've funded on preprod |
| `MAINNET_TXID`, `MAINNET_TXIDX` | The collateral UTxO you've funded on mainnet |
| `ALLOWED_HOSTS` | Keep `.ondigitalocean.app` only for the first health check; after step 2, replace it with the exact DO-issued hostname plus your custom domain, if any |

Do not paste an unquoted full JSON key object into the spec: YAML parses
it as a mapping instead of a string. The entrypoint intentionally accepts the
bare `cborHex` form so the checked-in spec remains unambiguous. If you inject
secrets through another mechanism, a correctly quoted full JSON string is
also accepted.

The `github.repo` field assumes
`logical-mechanism/Collateral-Provider`. If you're deploying a fork,
update it.

> ⚠️ The `value:` next to a `type: SECRET` env var goes into DO's
> encrypted store the moment you submit the spec. It is **not**
> retrievable afterwards — only updatable. `.do/app.local.yaml` is ignored by
> both Git and the Docker build context, but it is still a plaintext local
> secret file: keep mode 0600, protect backups, and never force-add it.

### 2. Create the app

```bash
doctl apps create --spec .do/app.local.yaml
```

App Platform will:
1. Clone the repo at the tracked branch (`main` on the live app).
2. Build the Docker image from `Dockerfile`.
3. Boot the container, wait for `/healthz` to return 200, then route
   traffic to it.

The first build typically takes 4–6 minutes. Watch progress:

```bash
doctl apps list
doctl apps get <app-id>
doctl apps logs <app-id> --type build --follow
```

Once live, the app gets a hostname like
`collateral-provider-abc12.ondigitalocean.app`. Update `ALLOWED_HOSTS`
in `.do/app.local.yaml` to include it (without the scheme) and remove the
temporary `.ondigitalocean.app` wildcard, then apply the
updated spec:

```bash
doctl apps update <app-id> --spec .do/app.local.yaml
```

### 3. Verify the deploy

```bash
# Healthcheck (note: the app's hostname, not your custom domain)
curl -fsS https://<app-hostname>/healthz

# Real signing request (preprod, with a real preprod tx CBOR)
curl -fsS -X POST https://<app-hostname>/preprod/collateral/ \
     -H 'Content-Type: application/json' \
     -d '{"tx":"<hex-tx-cbor>"}'
```

If `/healthz` returns 503, the signing keys probably didn't materialize
correctly. `doctl apps logs <app-id> --type run` will show the boot-time
error from `ApiConfig.ready()`.

### 4. Optional: custom domain

In the App Platform web console:
1. Add your domain under **Settings → Domains**.
2. Update your DNS to the `CNAME` DO provides.
3. DO provisions a free Let's Encrypt cert.
4. Add the domain to `ALLOWED_HOSTS` using the pull-edit-apply flow under
   [Updating env vars](#updating-env-vars). Never include a bare `*` — one
   wildcard voids every other entry in the list.

## Day-2 operations

### Updating env vars

**Always edit the live spec, never your local copy.** `.do/app.local.yaml` is
a snapshot taken when you created the app, and a running app drifts from it —
this one did, on the deployed branch, the throttle rate, and `ALLOWED_HOSTS`.
Applying a stale local file silently reverts every change made since.

```bash
doctl apps spec get <app-id> > /tmp/live.yaml
$EDITOR /tmp/live.yaml
doctl apps update <app-id> --spec /tmp/live.yaml
```

This triggers a rolling redeploy with the new values. Existing requests
finish on the old container before traffic shifts.

Values marked SECRET come back from `spec get` as encrypted `EV[1:...]`
blobs. Leave them untouched and they re-apply unchanged; replace one with
plaintext to rotate it.

### Rotating the signing keys

1. Generate a new key pair on a host that's not the App Platform
   instance.
2. Fund a new collateral UTxO under the new PKH.
3. Update `SKEY_CONTENTS`, `VKEY_CONTENTS`, `PKH`, and
   `PREPROD_TXID`/`MAINNET_TXID` together, in the live spec pulled via
   `doctl apps spec get` — all in one edit, so they apply atomically.
4. `doctl apps update <app-id> --spec /tmp/live.yaml`. App Platform rolls the
   new keys in; the old container drains. A brief race window where the
   advertised collateral UTxO doesn't match the advertised PKH is
   unavoidable — schedule rotation off-peak.

### Rolling back

App Platform retains previous deploys. Roll back via:

```bash
doctl apps list-deployments <app-id>
doctl apps create-deployment <app-id> --force-rebuild=false \
    --rollback-to <previous-deployment-id>
```

Or in the web console: **Activity** → click a previous deploy →
**Redeploy this version**.

### Editing the ban list / known-hosts registry

**App Platform does not support volumes.** Its filesystem is ephemeral and is
wiped on every deploy and container replacement, and the app spec has no mount
or volume field — DigitalOcean documents external storage (Spaces, a managed
database) as the only durable option. So the hot-reload property these files
have elsewhere does not exist here:

- `known.hosts.json` is baked into the image. Editing it means committing,
  merging to `main` and running the deploy.
- `bans.json` is **never present at all**. It is gitignored and excluded by
  `.dockerignore`, so `BANS_PATH` points at a file that does not exist and the
  ban list is permanently empty. If you need bans on App Platform, either bake
  a `bans.json` into the image by removing it from `.dockerignore`, or run the
  self-hosted deployment where the operator-editable file works as designed.

### The monthly list of places

The service answers 451 `{"detail": "not available in your region"}`, with
`Retry-After: 3600`, to addresses in the places US sanctions cover
comprehensively: Cuba, Iran, North Korea, and Ukraine's Crimea, Sevastopol,
Donetsk and Luhansk. Every path is refused except `/healthz`, `/livez` and
`/metrics`. The ranges are built into the image:
`collateral_provider/api/data/geo-blocked.txt`, with an identical copy at
`rs/src/geo-blocked.txt` for the Rust port. Both are the Seedelf data layer's
list (Seedelf-Wallet, `seedelf-data/api/data/geo-blocked.txt`), made from
[DB-IP](https://db-ip.com)'s free databases (CC BY 4.0) by
`scripts/geo-blocked.py`, which is the data layer's script with only its paths
changed.

**Refresh both services' lists together, from the same month's databases,** so
giveme.my and the data layer never refuse different addresses. DB-IP publishes
on the 1st of each month. Refresh after that, on a branch, then merge and
deploy:

```bash
# any machine, from the root of this repository
M=$(date -u +%Y-%m) && T=$(mktemp -d) \
  && curl -sSf -o "$T/dbip-country-lite-$M.csv.gz" "https://download.db-ip.com/free/dbip-country-lite-$M.csv.gz" \
  && curl -sSf -o "$T/dbip-city-lite-$M.csv.gz" "https://download.db-ip.com/free/dbip-city-lite-$M.csv.gz" \
  && python3 -I scripts/geo-blocked.py "$T/dbip-country-lite-$M.csv.gz" "$T/dbip-city-lite-$M.csv.gz" > "$T/geo-blocked.txt" \
  && cp "$T/geo-blocked.txt" rs/src/geo-blocked.txt \
  && mv "$T/geo-blocked.txt" collateral_provider/api/data/geo-blocked.txt \
  && git diff --stat -- collateral_provider/api/data/geo-blocked.txt rs/src/geo-blocked.txt \
  && echo "databases kept in $T for the data layer's refresh"
```

Then run the data layer's own refresh (its `deploy/README.md`, *The monthly
list of places*) on the same two files in `$T`, and check that the two lists
match from the version line down. Only the two header lines naming each service
may differ:

```bash
# any machine with both repositories checked out side by side
diff <(sed -n '/^# version/,$p' Collateral-Provider/collateral_provider/api/data/geo-blocked.txt) \
     <(sed -n '/^# version/,$p' Seedelf-Wallet/seedelf-data/api/data/geo-blocked.txt) \
  && echo "same ranges, same month"
```

- The script stops, writing nothing, if a country or region has no range: DB-IP
  may have renamed a region. Check its region names (the city database's fifth
  column) and update `REGIONS` in both repositories' scripts.
- The tests check that the list parses, places each country and region, and
  that the Python and Rust copies are byte-identical, so a bad or half-done
  refresh fails CI.
- The deploy workflow warns when the list is more than 45 days old, and the
  service logs the list's month at start: `Geo list 2026-12: 3410 ranges`.
- **When the places change** (OFAC adds or lifts a comprehensive program),
  change `COUNTRIES` or `REGIONS` and `api/geo.py`'s `PLACES` (and
  `rs/src/geo.rs`'s), refresh both services, and update the Seedelf Wallet's
  privacy policy in the same release.

Once a UTC day, the log gets one line with the previous day's count of
refusals per place, such as `Requests refused by place on 2026-12-01: IR 3`.
It carries no address and `-` for the request ID. Nothing else about a refused
request is logged. The count lives in `GEO_REFUSALS_PATH` (default
`<CACHE_DIR>/geo-refusals.json`), shared by gunicorn's workers under a lock.
On App Platform that file is lost with the container, so a deploy forgets the
day's count so far.

### Which address the service sees

The 451, the per-IP throttle, IP bans and the `/metrics` allowlist all key on
one address, `api.views._client_ip`. With `TRUSTED_PROXY_IPS` it walks
`X-Forwarded-For` right to left, but only when the immediate peer is in that
list. **On App Platform this has not been verified, and the evidence points
against it:**

- DigitalOcean's support article *Where can I find the client IP address of a
  request connecting to my app?* says App Platform uses `X-Forwarded-For` for
  "the IP address of the DigitalOcean ingress server that forwarded the
  request", and adds a `do-connecting-ip` header "that contains the client's
  IP address". It does not say whether a `do-connecting-ip` sent by the client
  is replaced.
- A third-party report (May 2026) saw App Platform's peer address in
  `100.64.0.0/10`, which the template's RFC1918 `TRUSTED_PROXY_IPS` does not
  cover. DigitalOcean does not document the range.

If either holds, every caller looks like a DigitalOcean address: the 451 never
fires, IP bans never match, and all callers share one throttle budget. Settle
it with a throwaway app that shows what a container receives. It runs on the
$5-a-month instance size, billed pro rata, and is deleted at the end.
`traefik/whoami` prints the TCP peer (`RemoteAddr`) and every header verbatim:

```bash
# your machine, with doctl authenticated; creates and then deletes a separate app
cat > /tmp/client-ip-check.yaml <<'EOF'
name: client-ip-check
region: nyc
services:
  - name: whoami
    image:
      registry_type: DOCKER_HUB
      registry: traefik
      repository: whoami
      tag: v1.12.0
    http_port: 8080
    instance_size_slug: apps-s-1vcpu-0.5gb
    instance_count: 1
    envs:
      - key: WHOAMI_PORT_NUMBER
        value: "8080"
EOF
doctl apps create --spec /tmp/client-ip-check.yaml --wait
CHECK_ID=$(doctl apps list --format ID,Spec.Name --no-header | awk '$2=="client-ip-check"{print $1}')
CHECK_URL=$(doctl apps get "$CHECK_ID" --format DefaultIngress --no-header)
echo "--- my address:"; curl -s https://icanhazip.com
echo "--- plain request:"; curl -s "$CHECK_URL/"
echo "--- forged headers:"; curl -s "$CHECK_URL/" -H 'X-Forwarded-For: 192.0.2.1' -H 'do-connecting-ip: 192.0.2.2'
doctl apps delete "$CHECK_ID" --force
```

Read the two answers:

| Line | What it settles |
|---|---|
| `RemoteAddr:` | The peer. In `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`, `TRUSTED_PROXY_IPS` already covers it; in `100.64.0.0/10`, add that range. |
| `Do-Connecting-Ip:` | Must be your own address in **both** answers. If the forged request shows `192.0.2.2`, or two values, a client can choose its own address: never set `CLIENT_IP_HEADER`. |
| `X-Forwarded-For:` | Where your address sits, if anywhere, and what follows it. The walk works only if your address is the rightmost hop outside `TRUSTED_PROXY_IPS`, and `192.0.2.1` is never chosen. |

If `do-connecting-ip` held your address both times, edit the live spec (pull,
edit, apply, as under [Updating env vars](#updating-env-vars)) so that:

- `TRUSTED_PROXY_IPS` covers the `RemoteAddr` range, and
- `CLIENT_IP_HEADER` is `do-connecting-ip`.

With `CLIENT_IP_HEADER` set, `_client_ip` reads that one header from a trusted
peer and ignores `X-Forwarded-For`. A missing, malformed or repeated header
falls back to the peer. A peer outside `TRUSTED_PROXY_IPS` is always taken
as-is.

### What's logged and kept

Nothing this service writes names a caller's IP address or the path and query
it asked for. gunicorn's access log is off (no `--access-logfile`), and Django's
5xx lines keep the reason and drop the path (`api.log_format.RequestDetailsFilter`).

| What | Holds | Kept |
|---|---|---|
| The service's own log: JSON lines on stderr, which App Platform captures as runtime logs | Start-up lines; each rejection's reason (`Tx Is Too Large`, ...); each witness issued, with network and duration but no address or transaction hash; 5xx reasons and tracebacks, without the path; the Host header of a request refused for an unknown host (the name the caller asked for, not its address); one line a day with the previous day's count of 451 refusals per place; and on every line the request ID, minted here or sent by the caller | As App Platform keeps runtime logs: **unknown, to confirm.** DigitalOcean's *View logs* page gives no retention period for runtime logs and says to forward them to keep them. |
| gunicorn's error log, in the same stream | Worker boots, timeouts and crashes. `Invalid request from ip=...` names the TCP peer, which on App Platform is the platform's router, not the caller. A crash outside Django can print the request line. | As above |
| App Platform's build and deploy logs | Build output; no requests | 90 days, per DigitalOcean's *View logs* page |
| App Platform's own record of each request (its router and the Cloudflare CDN in front of it) | Not visible to us. DigitalOcean doesn't document whether it, or Cloudflare for it, logs requests with callers' addresses. Insights shows aggregate request counts only. | **Unknown, to confirm** with DigitalOcean |
| Log forwarding (`log_destinations` in the app spec) | Everything in the runtime logs | Off unless the live spec has `log_destinations`. If it does, that provider's retention applies. |
| The throttle cache (`CACHE_DIR`, on the container's disk) | One file per recent caller address, named by an MD5 of the address, with its request times for the last minute | Until read after expiry or culled, and at most until the container is replaced (each deploy) |
| `GEO_REFUSALS_PATH` | Today's count of 451 refusals per place; no addresses or times | Cleared when the day's line is written, and with the container |

To check the live spec for log forwarding:

```bash
doctl apps spec get <app-id> | grep -n -A6 'log_destinations' || echo "no log forwarding"
```

On a self-hosted instance the service's log is the rotated `LOG_FILE`
(1 MiB × 3) or the journal, kept as long as the host's journald settings
allow. The shipped nginx template has its access log off, and the systemd
unit runs gunicorn without one.

### Scraping `/metrics`

Off by default. To turn on, add to `.do/app.local.yaml`:

```yaml
- key: METRICS_ENABLED
  value: "True"
- key: METRICS_ALLOW_IPS
  value: 127.0.0.1,::1,<your-scraper-private-ip>
```

The scraper must be on a network App Platform considers "private" to
hit it — typically a same-VPC droplet. From the public internet,
`/metrics` 404s by design.

### Scaling

The current spec runs one `basic-xxs` instance. To scale:

- **Vertically.** Bump `instance_size_slug` to `basic-xs` / `basic-s`.
- **Horizontally.** Increase `instance_count`. ⚠️ The file-based
  cache backend (used by the throttle) is *per-instance* — at
  `instance_count > 1` the per-IP throttle counts independently per
  worker, so the effective rate is `N * COLLATERAL_THROTTLE_RATE`.
  Switch to a Redis-backed cache (`django-redis`, attach a DO Managed
  Redis) before relying on horizontal scaling.

## What's where on the deployed instance

```
/app/                                  image contents owned by root
  collateral_provider/
    manage.py
    .cache/                            file-based throttle cache (writable)
    staticfiles/                       collected by collectstatic at build
    api/
      key/                             EMPTY — keys land at /run/keys/
    bans.json                          NOT PRESENT (gitignored + dockerignored)
    known.hosts.json (parent dir)      baked into image; edit = commit + deploy
/run/keys/                             ephemeral writable layer, populated by entrypoint
  payment.skey                         from $SKEY_CONTENTS
  payment.vkey                         from $VKEY_CONTENTS
```

Mount `/run/keys` as tmpfs if your container platform supports it and you need
the materialized key files to be memory-backed. The default image guarantees
only that they are absent from image layers and discarded with the container.
