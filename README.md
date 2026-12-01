# permitd

OIDC Authorization Gateway for the Podman API, powered by [Cedar](https://www.cedarpolicy.com/).

permitd sits between GitHub Actions and a Podman socket, validating OIDC JWTs and evaluating fine-grained Cedar policies before proxying requests upstream. It enables secure, keyless CI/CD deployments without storing secrets.

## How It Works

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CF as Cloudflare Tunnel
    participant P as permitd
    participant PM as Podman Socket

    GH->>GH: Get OIDC token (audience: permitd)
    GH->>CF: POST /v5.4.2/libpod/containers/create<br/>Authorization: Bearer <jwt>
    CF->>P: Forward (TLS terminated at edge)
    P->>P: Validate JWT (RS256, GitHub JWKS)
    P->>P: Match route → action + resource
    P->>P: Evaluate Cedar policy
    alt Authorized
        P->>PM: Proxy to Unix socket
        PM-->>P: Response
        P-->>GH: 201 Created
    else Denied
        P-->>GH: 403 Forbidden
    end
```

## Architecture

```mermaid
graph LR
    GH[GitHub Actions] -->|OIDC JWT| CF[Cloudflare Tunnel]
    CF -->|:8080| TF[Traefik]
    TF -->|apps.walt3r.dev :8081| PD[permitd]
    TF -->|*.walt3r.dev| APP[App Containers]
    PD -->|Unix socket| PM[Podman]
    PM --> APP
```

## Features

- **Keyless auth** -- GitHub Actions OIDC tokens, no stored secrets
- **Fine-grained policies** -- Cedar attribute-based access control (repo, actor, resource)
- **Zero-copy proxy** -- Direct hyper-to-Unix-socket streaming
- **Route mapping** -- Configurable HTTP method + path pattern to Cedar action mapping
- **CLI tooling** -- `validate`, `check`, `routes`, `serve` subcommands
- **Structured logging** -- JSON or text format with tracing

## Quick Start

### Build

```bash
cargo build --release
```

### Configure

```toml
# config.toml
[server]
listen_addr = "0.0.0.0:8080"

[upstream]
socket_path = "/run/user/1000/podman/podman.sock"

[oidc]
jwks_cache_ttl_secs = 3600

# One block per trusted issuer. The token's `iss` picks the block; the token is then
# verified with that issuer's keys (found via OIDC discovery), audience and RS256.
[[oidc.issuers]]
issuer = "https://token.actions.githubusercontent.com"
audience = "permitd"
principal_type = "Permitd::Workflow"          # Cedar entity type
id_claim = "repository"                       # claim used as the entity id
attributes = { repository = "repository", repository_owner = "repository_owner", ref = "ref", workflow_ref = "job_workflow_ref", actor = "actor", environment = "environment", runner_environment = "runner_environment" }
optional_attributes = ["environment"]         # absent -> ""; any other missing claim -> 401

[[oidc.issuers]]
issuer = "https://ai.walt3r.dev"              # Finxul AI backend
audience = "permitd"
principal_type = "Permitd::Service"
id_claim = "sub"
attributes = { issuer = "iss", sub = "sub" }
max_lifetime_secs = 3600                      # reject tokens with exp - iat > 1 h

[cedar]
schema_path = "/path/to/schema.cedarschema"
policy_dir = "/path/to/policies/"

[routes]
mapping_file = "/path/to/routes.podman.toml"

[logging]
format = "text"
level = "info"
log_authorized = true
log_denied = true
```

The old single-issuer form (`[oidc] issuer = "..."`, `audience = "..."`) is **deprecated but still accepted**: it becomes the GitHub Actions block above, and permitd logs a warning. Using both forms at once is an error.

### Write a Cedar Policy

```cedar
// Allow myorg/myapp workflows to deploy containers
permit (
    principal is Permitd::Workflow,
    action in [
        Permitd::Action::"containers:create",
        Permitd::Action::"containers:start",
        Permitd::Action::"containers:stop",
        Permitd::Action::"containers:remove",
        Permitd::Action::"images:pull"
    ],
    resource
)
when {
    principal.repository == "myorg/myapp" &&
    principal.actor == "deployer" &&
    resource.name like "myapp-*"
};
```

### Run

```bash
# Start the server
permitd serve --config config.toml

# Validate policies without starting
permitd validate --schema schema.cedarschema --policies ./policies/

# Dry-run an authorization check
permitd check --config config.toml \
  --principal myorg/myapp \
  --action containers:start \
  --resource mycontainer

# ...as the Finxul backend (Service principal; --attr overrides attributes)
permitd check --config config.toml --principal-type Service \
  --principal finxul-ai-backend --action secrets:reveal \
  --resource-type Secret --resource finxul-ai-home-blog

# List route mappings
permitd routes --mapping routes.podman.toml
```

## Deployment

### Deploy Script

The deploy script handles the full cycle: build, stop service, copy binary + config, restart.

```bash
# Full build + deploy
sudo scripts/deploy.sh

# Config-only deploy (skip cargo build)
sudo scripts/deploy.sh --skip-build
```

This copies the binary to `/usr/local/bin/permitd` and config files (schema, routes, policies) to `/home/permitd/config/`, then restarts the systemd user service.

### Initial Setup

For first-time setup on a new machine, use the setup script to create the permitd user, directories, and systemd service:

```bash
sudo scripts/setup-permitd-user.sh
```

### Upgrading to multi-issuer permitd

Policies are now **validated against the schema in strict mode at startup**, and permitd refuses to start on errors. In particular, a policy that reads a principal attribute without `principal is Permitd::Workflow` fails (Cedar would silently skip it at runtime, which disables a `forbid` guardrail). Check the live directory before restarting:

```bash
permitd validate --schema schema.cedarschema --policies /home/permitd/config/policies --routes routes.podman.toml
```

Also copy the new `examples/routes.podman.toml`: create routes now authorize on the body's `name`, and the secrets/restart/exists routes are new.

**Create bodies are screened** (container, pod and volume create). Deploy the updated `run/policies` together with the binary, or existing deploys break: a create that attaches a pod, named volume or network now also needs `pods:use` / `volumes:use` / `networks:use` on that object (pong and Transcendence now permit their own objects and the `apps` network). A create that reaches outside itself needs `create:unconfined`, which the guardrail forbids for every workflow. That covers host paths (`mounts`, overlay volumes), host or another container's namespaces, `volumes_from`, devices, `privileged`, any field permitd does not recognise, and volumes backed by driver options.

### TODO

- [ ] Create a Debian package (`.deb`) for permitd following Debian packaging best practices (`debian/` directory with `control`, `rules`, `changelog`, `postinst`, etc.). This would replace the manual deploy script with proper `dpkg`/`apt` installation, systemd service management via `dh_installsystemd`, and config file handling via `conffiles`.

## Cedar Schema

Each issuer maps its tokens to one principal type (see Configure).

### Principal: `Permitd::Workflow` (GitHub Actions)

| Attribute | Source | Example |
|-----------|--------|---------|
| `repository` | OIDC `repository` | `waltervargas/pong` |
| `repository_owner` | OIDC `repository_owner` | `waltervargas` |
| `actor` | OIDC `actor` | `waltervargas` |
| `ref` | OIDC `ref` | `refs/heads/main` |
| `workflow_ref` | OIDC `job_workflow_ref` | `waltervargas/pong/.github/workflows/docker.yml@refs/heads/main` |
| `environment` | OIDC `environment` | `production` |
| `runner_environment` | OIDC `runner_environment` | `github-hosted` |

### Principal: `Permitd::Service` (e.g. the Finxul AI backend)

| Attribute | Source | Example |
|-----------|--------|---------|
| `issuer` | `iss` | `https://ai.walt3r.dev` |
| `sub` | `sub` | `finxul-ai-backend` |

`Permitd::AwsPrincipal { account, arn }` is reserved for AWS outbound identity tokens.

### Resources

| Entity | Attribute | Description |
|--------|-----------|-------------|
| `Container` | `name`, **tags** = labels | Real container name (IDs are looked up); `*` if create gives no name |
| `Image` | `name` | Image reference (e.g., `ghcr.io/org/app:tag`) |
| `Volume` | `name` | Volume name |
| `Network` | `name` | Network name |
| `Pod` | `name` | Pod name or `*` |
| `Secret` | `name` | Podman secret name |

### Actions

| Category | Actions |
|----------|---------|
| Containers | `create`, `start`, `stop`, `restart`, `remove`, `list`, `inspect`, `logs`, `exec` |
| Images | `pull`, `inspect`, `list`, `remove`, `build` |
| Volumes | `create`, `inspect`, `remove`, `list` |
| Networks | `create`, `remove`, `list` |
| Pods | `create`, `start`, `stop`, `remove` |
| Secrets | `create`, `remove`, `list`, `inspect`, `reveal` (inspect with `showsecret`), `use` (mount into a new container) |

## Secrets

- **Only the Finxul backend can read a secret's value** (`secrets:reveal`). The guardrail forbids it for every workflow, whatever other policies say. Any `showsecret` query key (any value, any case, percent-encoded or not) counts as a reveal.
- **Mounting is authorized per secret.** Container create evaluates `secrets:use` on every secret in `secrets[].Source` and `secret_env`, after resolving IDs to names. Workflows may never use `finxul-*` secrets except `finxul-ai-*` project keys, and only when the project's own policy allows it:

```cedar
permit (principal is Permitd::Workflow, action == Permitd::Action::"secrets:use", resource)
when { principal.repository == "waltervargas/pong" && resource.name == "finxul-ai-home-pong" };
```

- Finxul's own permissions are in `run/policies/finxul-ai-backend.cedar`: it manages `finxul-*` objects, restarts containers labelled `finxul.ai/project` (key rotation), and pulls only digest-pinned LiteLLM/Postgres images.

## Route Mapping

Routes map HTTP requests to Cedar actions and resources:

```toml
[[routes]]
method = "POST"
path_pattern = "/v{version}/libpod/containers/{id}/start"
action = "containers:start"
resource_type = "Container"
resource_from = "path:id"
```

Resource extraction modes:
- `path:id` -- Extract from URL path parameter (percent-decoded)
- `query:name` -- Extract from query string (percent-decoded; a repeated key is a 400)
- `body:name` -- Extract a top-level JSON string field, matched like Go's `encoding/json` (case-insensitive; ambiguous keys are a 400). Body capped at 1 MiB (413).
- `static:value` -- Use a fixed value
- `wildcard` -- Use `*` (any resource)

Optional route keys:
- `query_present = "k"` / `query_absent = "k"` -- match only if the query key is present/absent
- `enrich = "container"` -- look the container up first; policies see its real name and labels (tags)
- `body = "container_create"` -- also authorize `secrets:use` on every mounted secret

## GitHub Actions Integration

```yaml
deploy:
  runs-on: ubuntu-24.04-arm
  permissions:
    id-token: write  # Required for OIDC

  steps:
    - name: Get OIDC token
      id: oidc
      run: |
        TOKEN=$(curl -s -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
          "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=permitd" | jq -r '.value')
        echo "::add-mask::$TOKEN"
        echo "token=$TOKEN" >> "$GITHUB_OUTPUT"

    - name: Deploy container
      run: |
        curl -sSf -X POST \
          -H "Authorization: Bearer ${{ steps.oidc.outputs.token }}" \
          -H "Content-Type: application/json" \
          -d '{"name": "myapp", "image": "ghcr.io/org/app:latest"}' \
          "https://permitd.example.com/v5.4.2/libpod/containers/create"
```

## Policy Examples

**Read-only access for an org:**

```cedar
permit (
    principal is Permitd::Workflow,
    action in [
        Permitd::Action::"containers:list",
        Permitd::Action::"containers:inspect",
        Permitd::Action::"images:list"
    ],
    resource
)
when {
    principal.repository_owner == "myorg"
};
```

**Deploy scoped to specific repo, actor, and resources:**

```cedar
permit (
    principal is Permitd::Workflow,
    action == Permitd::Action::"images:pull",
    resource
)
when {
    principal.repository == "myorg/app" &&
    principal.actor == "deployer" &&
    resource.name like "ghcr.io/myorg/app:*"
};
```

## License

Apache-2.0
