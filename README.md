# funnel

A fast AI gateway. You give it your provider API keys; it issues its own keys
that you hand to users for their clients (opencode, for example). Requests are
passed through to the provider untouched apart from the key swap, and responses
are streamed back without buffering.

Status: phase 1 (proxy core). Usage tracking, budgets, rate limits, model
allowlists and the admin UI are not built yet.

## Quick start

```bash
cargo build --release
```

```bash
export FUNNEL_MASTER_KEY=$(./target/release/funnel master-key)
```

Keep that master key: it encrypts upstream API keys in the database, and the
server cannot start without it.

Add an upstream (any OpenAI-compatible API). The key is read from
`FUNNEL_UPSTREAM_KEY`, or from stdin if that is not set:

```bash
./target/release/funnel upstream add openrouter --base-url https://openrouter.ai/api/v1
```

Create a gateway key. It is printed once; only its hash is stored:

```bash
./target/release/funnel key create alice
```

Run the gateway:

```bash
./target/release/funnel serve --listen 127.0.0.1:8080
```

Clients then use `http://127.0.0.1:8080/v1` as the base URL and the `fnl_…`
key as the API key.

## Routing

| Gateway path          | Goes to                         |
| --------------------- | ------------------------------- |
| `/v1/<rest>`          | default upstream's base URL + `/<rest>` |
| `/u/<name>/v1/<rest>` | named upstream's base URL + `/<rest>`   |
| `/healthz`            | answered by the gateway         |

The first upstream added is the default; `upstream add --default` changes it.

## Managing keys and upstreams

```bash
funnel key list
funnel key revoke <id>
funnel upstream list
funnel upstream remove <name>
```

These can be run while the server is up. It picks up changes within about a
second, with no restart.

## Configuration

| Flag       | Environment           | Default          |
| ---------- | --------------------- | ---------------- |
| `--db`     | `FUNNEL_DB`           | `funnel.db`      |
| `--listen` | `FUNNEL_LISTEN`       | `127.0.0.1:8080` |
|            | `FUNNEL_MASTER_KEY`   | required         |

The gateway serves plain HTTP. Put it behind a TLS-terminating proxy before
exposing it beyond localhost.

## How it stays fast

The request path never touches the database. Keys and upstreams live in an
in-memory snapshot that is swapped atomically when the database changes, so a
request costs one SHA-256, one hash-map lookup and a pooled upstream
connection.
