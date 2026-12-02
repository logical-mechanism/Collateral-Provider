# Altruistic Collateral Provider API

A small Django + DRF service that signs Cardano transactions using a shared
collateral UTxO. Users build their smart-contract transaction including this
provider's collateral UTxO and PKH, POST the CBOR to `/collateral`, and get
back a vkey witness they attach to the witness set before submitting on chain.

The whole product is one endpoint:

```
POST /<environment>/collateral/   { "tx": "<hex cbor>" }   →   { "witness": "<hex cbor>" }
```

Before any of it, a request from a place US sanctions cover comprehensively
gets a 451 (see [Places it isn't offered in](#places-it-isnt-offered-in)).

Validation pipeline (cheap to expensive — first failure short-circuits the rest):

1. Banned IP / unknown environment
2. CBOR decodes; tx ≤ 16 KiB
3. Top-level shape is `[body, witnesses, is_valid, aux]` with `is_valid == true`
4. Inputs do **not** include the collateral UTxO (would consume it)
5. No output addresses are on the manual ban list
6. `body[13]` contains exactly one collateral input: the configured UTxO
7. Provider PKH **is** in `body[14]` (required signers)
8. Body field 11 commits to the submitted redeemers/datums under the current
   protocol cost models
9. Koios/Ogmios returns a non-empty phase-2 result for exactly those redeemer
   pointers, and every execution budget committed in the witness set is at
   least the evaluated requirement

If all nine pass, the exact body-byte slice from the submitted transaction is
Blake2b-256 hashed, signed Ed25519 with the on-disk skey via PyNaCl, and the
witness CBOR `[0, [pubkey, signature]]` is returned hex-encoded.

No Cardano CLI or Blockfrost API key is required. By default the two upstream
queries (current protocol parameters and phase-2 evaluation) use a public Koios
endpoint per environment. That evaluator is a funds-at-risk trust dependency:
JSON-RPC correlation, response bounds, and local script-data/budget checks
protect against mixups and malformed replies, but a malicious evaluator can
still lie about script execution. Mainnet operators should point
`*_KOIOS_URL` at infrastructure they operate or independently trust.

### Collateral safety boundary

The returned vkey witness signs the transaction body. Cardano's outer
`is_valid` flag and witness set are not part of that hash; the ledger requires
the flag to agree with phase-2 execution. A phase-1 failure (expired validity
interval, missing input or signature, unbalanced value, and similar failures)
rejects the transaction without consuming collateral. Collateral is collected
only for a phase-2-invalid transaction submitted with `is_valid=false`.

To keep wallet integration straightforward, this API does not require CIP-40
`collateral_return` or `total_collateral` fields. Builders may and are
encouraged to use them to bound the provider's loss on the invalid branch.
When `collateral_return` (body field 16) *is* present it is validated: its
payment credential must be this provider's key hash, and script addresses are
refused. The field decides who receives the collateral remainder on the
invalid branch, so leaving it unchecked would let a third party profit from
burning the provider's UTxO. The provider requires an actual non-empty Plutus
evaluation before signing.

One residual is not closed by any local check: a transaction commits to the
cost models through field 11, but nothing commits it to the **major protocol
version**, and Plutus keys builtin semantics and UPLC decoder strictness on
that value. Operators must therefore rotate the collateral UTxO before each
hard fork — see [SECURITY.md](SECURITY.md). Spending the advertised UTxO makes
every previously issued witness phase-1 invalid.

Non-empty `additional_utxos` is intentionally unsupported and cannot be
enabled by configuration. A reference to an unsubmitted parent transaction
does not prove what output that parent will create, while modern Ogmios
versions may prefer caller-supplied values over resolved ledger values. Safe
future-output support would require the complete parent transaction CBOR (and
verification that its body hashes to the reference) or an authoritative
mempool source. Until then, omitted or empty compatibility input is accepted
but never forwarded.

Operators must use a dedicated payment key that controls only the advertised
collateral UTxO. A body signature authorizes every use of that key hash in the
body, not merely the field labeled "collateral"; never reuse it for ordinary
wallet funds, stake credentials, native-script policies, or governance keys.

### Places it isn't offered in

The service isn't offered where US sanctions cover a whole country or region:
**Cuba, Iran, North Korea, and Ukraine's Crimea, Sevastopol, Donetsk and
Luhansk.** A request from an address there gets:

```
HTTP/1.1 451 Unavailable For Legal Reasons
Retry-After: 3600

{"detail": "not available in your region"}
```

This applies on every path except `/healthz`, `/livez` and `/metrics`. The
refusal comes before the request body is read, so it costs the caller's
throttle budget nothing and the ban list never sees it. It carries CORS
headers, so a browser-based wallet can read it. The Seedelf data layer refuses
the same places with the same body. A region is the whole oblast as the list
names it, so some unoccupied parts of Donetsk and Luhansk are refused too. A
VPN or Tor exit is placed where it is, not where its user is.

The address ranges are built in, so no lookup leaves the server. They are the
Seedelf data layer's list, made from [DB-IP](https://db-ip.com)'s free "lite"
databases (IP Geolocation by DB-IP, CC BY 4.0) by
[`scripts/geo-blocked.py`](scripts/geo-blocked.py), and stored in
[`collateral_provider/api/data/geo-blocked.txt`](collateral_provider/api/data/geo-blocked.txt)
(with an identical copy for the Rust port). The list is refreshed monthly,
**together with the data layer's**, so the two services never refuse different
addresses: see [docs/DEPLOY.md](docs/DEPLOY.md#the-monthly-list-of-places).

Nothing about a refused request is logged, neither its address nor its place.
Once a UTC day the log gets one line with the previous day's count of refusals
per place.

The refusal is only as good as the address the service sees. On DigitalOcean
App Platform that address comes from `do-connecting-ip`, which the platform
was measured to replace with the caller's real address whatever the caller
sends. It needs `TRUSTED_PROXY_IPS=100.64.0.0/10` and
`CLIENT_IP_HEADER=do-connecting-ip`; without them, as in 1.4.0, every caller
looks like the platform's router and callers in Iran were served (2 December
2026). [docs/DEPLOY.md](docs/DEPLOY.md#which-address-the-service-sees) has
the measurement and the acceptance test.

### Why use it

Providing collateral from your own wallet is a privacy and key-management
concern. This service lets many users share a single collateral UTxO without
each running their own. New users can transact before ever having to set one
up themselves.

### Example use

```bash
curl -X POST https://www.giveme.my/preprod/collateral/ \
     -H 'Content-Type: application/json' \
     -d '{ "tx": "84a900d901028182582000...f5f6" }'
```

Replace `preprod` with whichever network the host you're calling supports.
For client-side examples in Python and Bash, see [`scripts/`](scripts/).
Full-node and desktop-wallet implementers should use the
[`wallet integration contract`](docs/WALLET_INTEGRATION.md), including its
body-byte preservation and local witness-verification requirements.

### Other endpoints

- `GET /livez` — process liveness probe. Returns 200 whenever Django can serve requests.
  It and `/healthz` answer from every place, including those refused with 451.
- `GET /healthz` — signing-readiness probe. Cryptographically rechecks the
  current signing key, verification key, and PKH; returns 503 with a public-safe
  `problems` list on failure. It never calls Koios and is not rate-limited.
- `GET /known_hosts/` — full known-providers registry as JSON.
- `GET /` — public landing page (PKH, configured networks, doc links).

Every response carries an `X-Request-ID` header (mint a 12-character ID per
request, or echo a safe client-supplied ID of up to 64 ASCII characters).
Accepted client characters are letters, digits, `.`, `_`, `:`, and `-`;
unsafe or overlong values are replaced rather than reflected into logs or
headers. The ID is stamped on every log line emitted during the request, so
a user reporting a bad response can give you a single value to grep for.

### What's logged and kept

No log line names a caller's IP address or the path it asked for. gunicorn runs
without an access log. Django's 5xx lines keep the reason and drop the path.
Success records keep the request ID, network and duration but omit transaction
hashes, avoiding a durable link between network identities and on-chain
activity. The only trace of a 451 is the daily count per place.

On App Platform these logs are the platform's runtime logs, and DigitalOcean
documents no retention period for those: **unknown, to confirm.** Build and
deploy logs are kept 90 days. Whether DigitalOcean (or Cloudflare, which
fronts App Platform) keeps its own per-request records with callers' addresses
is undocumented: **unknown, to confirm.** The throttle keeps each recent
caller's request times in a file named by a hash of the address, on the
container's disk: at least a minute, until the file is next read or culled,
and never past the next deploy, which replaces the container. The full table is in
[docs/DEPLOY.md](docs/DEPLOY.md#whats-logged-and-kept).

### API documentation

When the server is running, interactive OpenAPI docs are available at:

- `/api/docs/` — Swagger UI
- `/api/redoc/` — ReDoc
- `/api/schema/` — raw OpenAPI 3 schema

### Error responses

Every error from the wallet-facing collateral endpoint uses a single shape:

```json
{ "detail": "<human-readable message>" }
```

That includes validation failures (400), unknown API paths (404),
method-not-allowed (405), missing `Content-Length` (411), request body too
large (413), unsupported media type (415), throttling (429), a refused place
(451, `{"detail": "not available in your region"}`, lowercase as the Seedelf
data layer sends it), and upstream/local signing unavailability (503). The shape does not depend on the
client's `Accept` header — the endpoint always renders JSON. Field names from
internal serializers are not leaked. Auxiliary HTML and observability
endpoints have their own response formats.

## Two implementations

The service ships in two forms that speak the same wire contract:

- **Python (Django + DRF)** — `collateral_provider/`. The reference
  implementation and the frontend: landing page, `/api/docs`, `/api/redoc`.
- **Rust (axum)** — [`rs/`](rs/). An API-only port for operators who would
  rather deploy one static binary than gunicorn plus a Python runtime.

```bash
cd rs && cargo build --release && ./target/release/collateral-provider
```

Both read the same environment variables and the same `known.hosts.json`, so
one configuration drives either, and the two can run side by side. The Rust
port reproduces the pipeline order, the validation rules, the
`{"detail": "..."}` envelope, and the error strings exactly; its handful of
deliberate differences — an in-process throttle instead of a shared file
cache, `KOIOS_MAX_IN_FLIGHT` as a whole-process budget rather than per worker,
and no HTML surface — are tabulated in [rs/README.md](rs/README.md).

Because Rust has no `cbor2`, the port carries its own CBOR codec with exact
byte-span tracking, which the signing path depends on. It is tested against
162 real transactions spanning Byron through Conway, each checked against the
hash the chain itself assigned, plus the RFC 8949 vectors, a ~267,000-input
differential fuzz against `cbor2`, and adversarial robustness sweeps. See
[rs/README.md](rs/README.md#how-it-is-tested).

## Setup

```bash
python3 -m venv venv
source venv/bin/activate

# Service only:
pip install -r requirements.txt

# Service + tests + linter + stress tooling:
pip install -r requirements-dev.txt

cp collateral_provider/sample.env collateral_provider/.env
# fill in PKH, the network TXIDs, ALLOWED_HOSTS, etc.
```

Direct dependencies live in `requirements.in` and `requirements-dev.in`. The
`*.txt` files are lockfiles regenerated with `pip-compile`:

```bash
pip-compile --upgrade --strip-extras requirements.in
pip-compile --upgrade --strip-extras requirements-dev.in
```

The signing identity is validated via `api.apps.ApiConfig.ready`: the signing
key must derive the configured verification key, which must derive the
configured PKH. `PKH` and the network TXIDs are canonicalized to lowercase at
settings load, so a value pasted in uppercase can no longer produce a service
that reports itself healthy and then rejects every transaction. Collateral
TXIDs and indices are additionally length-checked when `ENVIRONMENT` is not
`development`, so a local setup can leave a network blank.

## Testing

```bash
./test.sh                        # everything
./test.sh api.tests.test_views   # single module
./test.sh -v 2                   # verbose
```

Or directly:

```bash
cd collateral_provider
python3 manage.py test
python3 -m coverage run --rcfile=../pyproject.toml manage.py test
python3 -m coverage report
```

## Linting

```bash
./lint.sh         # check
./lint.sh --fix   # auto-fix what's safe
```

## Running the server

```bash
cd collateral_provider
python3 manage.py runserver                 # dev
gunicorn collateral_provider.wsgi:application  # prod (behind a TLS proxy)
```

In production this expects to sit behind a TLS-terminating reverse proxy
(nginx, Caddy, etc.). Django trusts `X-Forwarded-Proto` from the proxy via
`SECURE_PROXY_SSL_HEADER`. The proxy is also responsible for HSTS and any
HTTP→HTTPS redirects. Configure `TRUSTED_PROXY_IPS` with only the proxies
that can directly forward traffic to gunicorn. The service validates
`X-Forwarded-For` and walks it from right to left across those trusted hops,
so a caller-prefixed leftmost value cannot override the proxy-appended client
address. The proxy should still replace or correctly append the header and
prevent direct public access to gunicorn.

This provider runs on DigitalOcean App Platform, which builds the
[`Dockerfile`](Dockerfile) and **deploys automatically on every push to
`main`** — see [`docs/DEPLOY.md`](docs/DEPLOY.md). Note that DigitalOcean
builds independently of GitHub Actions, so CI does not gate a release; branch
protection on `main` is what makes it meaningful.

If you would rather self-host than depend on a platform,
[`docs/UBUNTU_DEPLOY.md`](docs/UBUNTU_DEPLOY.md) documents a hardened
single-host setup: an unprivileged runtime user, a sandboxed systemd unit, an
nginx/TLS front end, and a restricted SSH forced command driven by
[`.github/workflows/deploy-production.yml`](.github/workflows/deploy-production.yml)
that builds an immutable release and rolls back on a failed readiness probe.
That path is maintained for other operators; it is not what runs here.

## Configuration

Every operational knob is overridable via `.env`. See
[`collateral_provider/sample.env`](collateral_provider/sample.env) for the
full list. The most useful overrides:

| Variable | Default | Purpose |
| --- | --- | --- |
| `SKEY_PATH` / `VKEY_PATH` | `api/key/payment.{skey,vkey}` | Move signing keys outside the checkout in production. |
| `COLLATERAL_THROTTLE_RATE` | `300/min` | Per-IP rate limit for `/<env>/collateral/`. A proxying integrator spends this from one address. |
| `KOIOS_MAX_IN_FLIGHT` | `4` | Per-process outbound Koios admission budget; excess requests fail fast with 503. |
| `PREPROD_KOIOS_URL` / `MAINNET_KOIOS_URL` | Koios public hosting | Point evaluation at self-hosted Koios or alternate networks. |
| `LOG_LEVEL` / `LOG_FILE` | `DEBUG`, `./debug.log` | Log severity / rotated-file path when file logging is selected. |
| `LOG_TO_CONSOLE` | `False` | Send all app and Django logs to stderr instead of opening `LOG_FILE`; use for systemd/journald or containers. |
| `CLIENT_IP_HEADER` | empty | A header the trusted proxy sets to the caller's address (e.g. `do-connecting-ip`). When set it is the only source: the peer must be in `TRUSTED_PROXY_IPS` and the header must hold exactly one valid address, or the request gets a 503 `Client Address Unavailable`. `X-Forwarded-For` is then ignored. Set it only for a proxy that [replaces the caller's own value](docs/DEPLOY.md#which-address-the-service-sees); on App Platform, `do-connecting-ip` with `TRUSTED_PROXY_IPS=100.64.0.0/10`. |
| `GEO_REFUSALS_PATH` | `<CACHE_DIR>/geo-refusals.json` | The day's count of 451 refusals per place, shared by gunicorn's workers. Counts only. |
| `CACHE_DIR` | `./.cache` | File-based cache directory used by the throttle. Must be writable by the service user; the systemd unit overrides it to `/var/cache/collateral-provider`. |

## Reporting security issues

See [SECURITY.md](SECURITY.md). Short version: email
support@logicalmechanism.io rather than opening a public issue.
