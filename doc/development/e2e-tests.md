# End-to-end tests

The end-to-end tests run a real Bor server, PostgreSQL and enrolled agents in
containers and drive them through the REST API, the way an administrator
would. They catch what unit tests cannot: the agent and the server
disagreeing, a policy that is stored but never written, a tamper that is not
restored, a revoked certificate that still works.

They live in their own Go module, `e2e/`, next to `server/` and `agent/`.

## Run them

You need Go and either podman or docker. Nothing is installed on the host.

```bash
make e2e
# or
cd e2e && go test -tags e2e -count=1 -v -timeout 30m ./...
```

One run takes about two minutes. Run a single test with `-run`:

```bash
cd e2e && go test -tags e2e -count=1 -v -run TestFirefoxLifecycle ./...
```

| Variable | Effect |
|---|---|
| `BOR_E2E_RUNTIME` | `podman` or `docker`. Default: podman if installed, otherwise docker. |
| `BOR_E2E_KEEP` | Any value leaves the containers and the network after the run, for inspection with `podman exec` / `docker exec`. Remove them yourself afterwards. |

CI runs the suite in the `e2e` job with docker on every push.

## What a run does

1. Builds static `bor-server` and `bor-agent` binaries from the working tree
   (`CGO_ENABLED=0`), and the `tls-endpoints` helper from `e2e/cmd`.
2. Builds the node image from `e2e/images/node/Containerfile`: Fedora with
   the tools some policy types need (`dconf`, `gsettings-desktop-schemas`,
   `polkit`) and `procps-ng` for the harness.
3. Creates a private container network `bor-e2e-<random>` and starts
   PostgreSQL and the server on it. The binaries are mounted read-only at
   `/opt/bor`. The web and policy ports are published on `127.0.0.1` at
   random host ports. The server gets a random key-encryption key
   (`BOR_MASTER_KEY_FILE`), so the secrets manager is available.
4. Signs in as `admin` with a random password.
5. Each test creates its own node group and starts its own node containers.
   A node is enrolled with a fresh token (trusting the server CA through
   `SSL_CERT_FILE`), then `bor-agent` runs as root inside the container and
   logs to `/var/log/bor-agent.log`.
6. All containers and the network are removed at the end.

Agents run without systemd and without a system D-Bus. The policy types
that need them (Systemd, Software updates, Package, session access through
logind) and the ones that need a kernel feature (SELinux, AppArmor, disk
encryption, firewalld at run time) report `INAPPLICABLE` or `ERROR` here and
are left to VM-based tests.

## Tests

| Test | Covers |
|---|---|
| `TestFirefoxLifecycle` | A released, bound policy is written to `policies.json` and reported compliant; a local edit is restored; deleting the binding removes the policy. |
| `TestPolkitRules` | A Polkit policy becomes a rules file under `/etc/polkit-1/rules.d` and is reported compliant. |
| `TestDconfKeysAndLocks` | The dconf keyfile, the lock file and the compiled database. |
| `TestPriorityConflict` | Two Firefox policies bound to one node at the same priority disagree on a setting: the server names the conflict before the second binding exists, the node writes neither value, keeps the settings only one policy sets and reports an error on both policies; a higher priority on one binding resolves it. |
| `TestCertificateRenewalAndRevocation` | The agent renews its certificate (`enrollment.renew_before` above the lifetime); the replaced certificate is refused once the new one is in use; revoking the node closes its open stream. |
| `TestReconnectAfterServerRestart` | After a server restart the agent reconnects and receives a policy bound afterwards. |
| `TestSecrets` | A policy setting that refers to a stored secret reaches the node as the value; a replaced value follows without a new release, also after a server restart; a node outside the scope of the secret keeps its settings and reports an error; a value that the setting referring to the secret does not accept is refused, and so is the release of a policy with such a secret; a secret in use cannot be deleted, a value cannot be read, an unknown reference is refused; the value appears in no log, API response or database dump. |
| `TestHealthEndpoints` | A server whose database refuses connections, is read-only or is frozen reports it on `/readyz` within five seconds, stays alive on `/healthz` and is ready again without a restart. |
| `TestClientAddressBehindBalancer` | Behind HAProxy with the PROXY protocol, an agent enrolls, receives a policy and reports a local change, and a node signs in over HTTP/2. The audit log and the sign-in limit use the address of the client; another client of the same balancer can still sign in. |
| `TestStrictOutboundCryptography` | A second server runs with `BOR_CRYPTO_STRICT_OUTBOUND=true`. A helper container offers two HTTPS services, one with classical key exchange only and one with a post-quantum hybrid only. The default server agrees on a key exchange with both; the strict server agrees with the hybrid one and is refused by the classical one. |

## Write a test

Tests are in package `e2e` under the `e2e` build tag (`//go:build e2e`),
so `go test ./...` without the tag compiles nothing. The harness is in
`e2e/harness`:

- `stack.API`: REST client signed in as admin (`CreateGroup`,
  `CreateReleasedPolicy`, `Bind`, `Unbind`, `SetBindingPriority`,
  `BindingConflicts`, `NodeByName`, `RevokeNode`,
  `ComplianceFor`, or `Do` for any other call).
- `newAgent(t, ctx, name, opts)`: a node group with one enrolled agent,
  online. On failure the test log gets the agent log and the tail of the
  server log.
- `agent.ReadFile`, `WriteFile`, `Exists`, `Glob`, `Log`, `WaitForLog`,
  `StopDaemon`, `StartDaemon`, `Credentials`.
- `stack.CallPolicyPort(ctx, creds)`: one gRPC call on the policy port with
  given credentials, to check what the server accepts.
- `waitFile`, `waitCompliant`, `waitOnline` and `harness.Eventually` for
  polling. Agents act asynchronously; never assert on state right after an
  API call.

Policy content is the JSON the policy editor stores, given as a Go map:

```go
pol, err := stack.API.CreateReleasedPolicy(ctx, stack.ID+"-firefox", "Firefox", map[string]any{
	"DisableTelemetry": true,
})
```

Give every resource a name that starts with `stack.ID` and give each test
its own agent, so tests do not see each other's policies. The file watcher
ignores changes for two seconds after the agent's own write; wait at least
that long before simulating a tamper.

`make lint-e2e` lints the module with the `e2e` tag.
