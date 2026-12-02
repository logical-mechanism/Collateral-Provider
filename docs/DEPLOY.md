# Deploying to DigitalOcean App Platform

**This is how the reference provider (www.giveme.my) runs.** App Platform
builds the repo's [`Dockerfile`](../Dockerfile) and deploys automatically on
every push to the tracked branch.

> **Merging to the tracked branch ships to production.** The live app is
> configured with `branch: main` and `deploy_on_push: true`, so a merged pull
> request is a release — there is no promotion step and no approval gate.
> DigitalOcean also builds from GitHub independently of GitHub Actions, so a
> red CI run does not stop a deploy; required status checks on the branch are
> what make CI meaningful.
>
> Blast radius is bounded: App Platform keeps the current deployment serving
> until the new one passes its `/healthz` check, so a container that fails to
> boot leaves production up rather than taking it down.

If you would rather deploy on hardware you control, with manual approval and
an explicit rollback path, see [UBUNTU_DEPLOY.md](UBUNTU_DEPLOY.md).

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

- `known.hosts.json` is baked into the image. Editing it means committing and
  merging to the deployed branch, which is itself a release.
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
- The service logs the list's month at start: `Geo list 2026-12: 3410 ranges`.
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
one address, `api.views._resolve_client` (`routes::client_address_of` in
`rs/`). On App Platform it comes from `do-connecting-ip`, and only with these
two settings in the live spec:

```
TRUSTED_PROXY_IPS=100.64.0.0/10
CLIENT_IP_HEADER=do-connecting-ip
```

**Without them, no caller is identified.** Release 1.4.0 shipped with
`TRUSTED_PROXY_IPS` set to the RFC1918 ranges and no `CLIENT_IP_HEADER`. On 2
December 2026 all eight of check-host.net's probe machines in Iran got 200
from `/known_hosts/`, although every one of their addresses is in the list's
Iranian ranges. The service resolved every request to the router's own
address, which is outside RFC1918, so the 451 never fired, IP bans never
matched, and every caller shared one throttle budget.

#### What App Platform delivers

Measured on 2 December 2026 with a temporary, token-gated echo deployed in the
service itself (added in #50, removed in #51). It sent 66 requests from one
public IPv4 address, half to `www.giveme.my` and half to the default
`*.ondigitalocean.app` hostname, over HTTP/2 and HTTP/1.1. The two hostnames
behaved the same.

| What the container receives | Measured |
|---|---|
| TCP peer | Always `100.127.4.132`. That is in `100.64.0.0/10` (shared address space, RFC 6598), **not RFC1918**. |
| `do-connecting-ip` | Always the caller's real address. **Replaced** whatever the caller sent: an IPv4 value, an IPv6 value, the header twice, a comma list, a mixed IPv4/IPv6 list, an empty value, a malformed value, and three capitalisations over HTTP/1.1. Nothing the caller sent was kept or appended, and nothing was refused. |
| `X-Forwarded-For` | `<client>,<Cloudflare edge address>`. A value the caller sends is **kept** in front. Its rightmost entry is Cloudflare, not the caller, so the `X-Forwarded-For` walk can't identify callers here even with the router trusted. |
| `X-Real-IP` | Never arrives, even when the caller sends one. |
| `CF-Connecting-IP`, `CF-Connecting-IPv6` | Never arrive. A request that carries `CF-Connecting-IP` gets the edge's 403 (Cloudflare's error 1000). |

DigitalOcean documents the first two rows' meaning: "App Platform adds a
`do-connecting-ip` HTTP header that contains the client's IP address", and
uses `X-Forwarded-For` "for the IP address of the DigitalOcean ingress server"
([DigitalOcean](https://docs.digitalocean.com/support/where-can-i-find-the-client-ip-address-of-a-request-connecting-to-my-app/)).
It does not document the replacement or the router's range; both rows above
are measurements, not guarantees.

**Not measured:** a caller connecting over IPv6, since no IPv6 route was
available; whether the router uses more than the one address seen; and a
written guarantee from DigitalOcean, which has been asked.

`TRUSTED_PROXY_IPS` is the whole `100.64.0.0/10` block rather than the one
address seen. If DigitalOcean moves the router within it, every request would
otherwise get a 503. The peer check is a second line of defence. What makes
the header trustworthy is that the platform replaces what the caller sends,
and that is what the acceptance check below re-tests.

The path in front of the service:

| | |
|---|---|
| DNS | `giveme.my` is hosted at DigitalOcean. The apex's A and AAAA records are App Platform's shared ingress addresses (`162.159.140.98`, `172.66.0.96`, `2606:4700:7::60`, `2a06:98c1:58::60`), and `www` is a CNAME to the app's `*.ondigitalocean.app` name. No Cloudflare zone of ours is in front. |
| The edge | App Platform's built-in CDN, which DigitalOcean says is Cloudflare. It answers only the app's registered hostnames: an unknown name fails the TLS handshake, our name with a forged `Host` gets the edge's own 403, and plain HTTP is redirected. Nothing documents any other way into the container. |
| The default hostname | The same app behind the same edge, so it gets the same checks; it is not a way around them. |
| Caching | The edge honours `Cache-Control`. Static files were `public, max-age=60` and served from the edge (`cf-cache-status: HIT`, same request ID) without reaching the service. Everything is now `private` or `no-store` (`NoSharedCacheMiddleware`), and both refusals are `no-store`. |

#### How the address is read with `CLIENT_IP_HEADER` set

That one header is the only source, and only from a peer in
`TRUSTED_PROXY_IPS`. It must hold exactly one valid address, IPv4 or IPv6; an
IPv4-mapped IPv6 address counts as its IPv4 address. Anything else gets a 503
`{"detail": "Client Address Unavailable"}` on every path except `/healthz`,
`/livez` and `/metrics`, before the throttle or the bans see it: a peer
outside the list, a missing or empty header, a repeated one (it arrives
comma-joined), or a malformed value. The request is never judged by the
router's own address. `X-Forwarded-For` is ignored. The log line names which
check failed, never a value. IPv6 callers share a throttle budget per /64.

Without `CLIENT_IP_HEADER`, self-hosting behind nginx and local development
keep the `X-Forwarded-For` walk as before.

#### Turning it on

The code must be deployed first: with an older release, `CLIENT_IP_HEADER`
falls back to the router's address instead of refusing. Then edit the live
spec (pull, edit, apply, as under [Updating env vars](#updating-env-vars)) so
that `TRUSTED_PROXY_IPS` is `100.64.0.0/10` and `CLIENT_IP_HEADER` is
`do-connecting-ip`.

Applying it redeploys. If the router turns out to be outside the block, every
request except the health checks gets the 503, while `/healthz` stays green.
Remove `CLIENT_IP_HEADER` the same way to undo it.

#### Checking it in production

Run this after turning it on, and after any change to these settings or to
the platform in front:

```bash
# your machine, in a permitted place, from the repository root
scripts/bash/check-client-ip.sh https://www.giveme.my "$(doctl apps list --output json | jq -r '.[] | select(any(.spec.services[]?; .github.repo == "logical-mechanism/Collateral-Provider")) | .default_ingress')"
```

It checks:
- real callers in Iran get the 451, over three rounds so that both gunicorn
  workers answer some;
- callers elsewhere get 200;
- forged headers carrying either kind of address never produce a 451;
- the same on the default hostname;
- IPv6, if your machine has it;
- no path is served from the edge cache.

`THROTTLE_TEST=1` also spends your own collateral budget and expects a 429; a
second network must then still get 400. The exit status is the number of
failures.

#### Measuring again

If the platform changes, or to test an IPv6 caller, bring the echo back
temporarily: revert #51 (`git revert` of its merge). It answers
`GET /diag/client-ip/` with `Authorization: Bearer <CLIENT_IP_DIAG_TOKEN>` and
returns the peer, the raw forwarding headers and the resolved address for
that request only. It is a 404 until `CLIENT_IP_DIAG_TOKEN` (32+ characters)
is set as an encrypted variable, and it logs nothing. Remove the code and the
variable again afterwards.

#### A second, independent layer (not set up)

Cloudflare's own geography rules would need a Cloudflare zone of ours in
front, which this deployment doesn't have. DigitalOcean documents that only as
its "external CDN" setup: the domain moves to the Cloudflare zone, proxied,
and is removed from App Platform, with the app's `*.ondigitalocean.app` name
as the origin. Then:

- the default hostname bypasses the zone, so the zone would add a secret
  request header (Transform Rules, on every plan) and App Platform would drop
  requests without it (`ingress.secure_header` in the app spec reference,
  untested here). Cloudflare rates a secret header "moderately secure";
  Authenticated Origin Pulls needs an origin that checks client certificates,
  which App Platform doesn't offer;
- `ip.src.country` covers Cuba, Iran and North Korea on any plan, but the
  region field for Crimea, Sevastopol, Donetsk and Luhansk
  (`ip.src.subdivision_1_iso_code`) needs the Business plan;
- App Platform's edge settings need a custom domain on the app, which this
  setup removes.

It would be a second opinion, not a replacement: the service's own check
stays the one that is tested and logged. Revisit it if a later measurement
shows the platform's header can't be trusted.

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
