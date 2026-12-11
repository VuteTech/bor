# Testing and linting

This page lists the checks a change has to pass, how to run each one locally,
and how CI runs them. A pull request is expected to be green on all of them.

| Check | Local command | Runs in CI |
|---|---|---|
| Go tests | `make test` | yes (`test` job) |
| PKCS#11 key storage, against a throwaway SoftHSM token (needs `softhsm2-util` and a C compiler) | `make test-pkcs11` | yes (`test` job) |
| End-to-end tests | `make e2e` | yes (`e2e` job) |
| golangci-lint (includes gofmt and goimports) | `make lint-server`, `make lint-agent`, `make lint-e2e` | yes (`lint` job) |
| Frontend design-token guardrail | `make check-frontend-tokens` | yes (`lint` job) |
| Frontend typecheck | `npm run typecheck` | yes (`build-server-frontend` job) |
| Frontend component tests | `make test-frontend` | yes (`build-server-frontend` job) |
| Frontend build | `npm run build` | yes (`build-server-frontend` job) |
| Frontend accessibility lint | `make lint-frontend` | no, run it locally |

`make lint` runs `lint-server`, `lint-agent`, `lint-e2e`, `lint-frontend`
and `check-frontend-tokens` in that order.

The end-to-end tests have their own page: [End-to-end tests](e2e-tests.md).

## Go tests

```bash
make test           # test-server and test-agent, verbose
make test-server    # cd server && go test -v ./...
make test-agent     # cd agent && go test -v ./...
```

Run a single test or package:

```bash
cd server && go test -v -run TestFunctionName ./internal/services/...
cd agent  && go test -v -run TestFunctionName ./internal/policy/...
```

Tests live next to the code (`*_test.go`), mostly in the same package so they
can exercise unexported functions; a few use an external `_test` package.
Conventions:

- Write table-driven tests for functions with more than one interesting
  case: a slice of cases with a `name`, the inputs and the expected result,
  and a `t.Run(tc.name, ...)` loop.
- Use `t.TempDir()` for anything that writes files. Never write to
  hard-coded system paths such as `/etc` from a test.
- Mock at interface boundaries (repositories, clients), not deep inside a
  call chain.
- Avoid `time.Sleep`; synchronize with channels or other primitives.

A new feature or bug fix comes with tests. Because the agent module depends
on the server module through a `replace` directive, run both test suites
when you change anything under `server/` that the agent imports (in
practice: the generated protobuf code).

### Coverage

```bash
make coverage
```

This writes `coverage.out` and an HTML report `coverage.html` in both
`server/` and `agent/`.

## golangci-lint

Each module has its own configuration (`server/.golangci.yml`,
`agent/.golangci.yml`, golangci-lint configuration format version 2). It
enables, among others, `errcheck`, `govet` (with `shadow`), `staticcheck`,
`gosec`, `gocritic`, `revive`, `unparam` and `bodyclose`, and the `gofmt` and
`goimports` formatters. `gosec` and `errcheck` are relaxed in `_test.go`
files.

```bash
make lint-server
make lint-agent
```

A Go change is complete only when both report 0 issues.

!!! warning "Use the latest golangci-lint"
    CI runs golangci-lint through `golangci/golangci-lint-action` with
    `version: latest`. A local golangci-lint that is a few releases behind
    can miss checks that CI enforces, so a clean local run means little.
    Upgrade to the latest release before you trust the result:

    ```bash
    go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
    golangci-lint --version
    ```

    Note that `make install-deps` installs the module path shown above. Check
    with `golangci-lint --version` that the binary on your `PATH` is the
    version you just installed.

When a finding is a deliberate exception, suppress it on the line with a
`//nolint:<linter> // reason` comment that explains why, as the existing
code does. Do not disable linters globally.

## Security scans

```bash
make security
```

runs the checks of the **Security scan** job in CI. The same checks run
every day against the default branch, because a new advisory can affect
code that has not changed.

| Target | Tool | Fails when |
|---|---|---|
| `make security-go` | [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) on the server, agent and e2e modules | The code calls a function with a known vulnerability. A vulnerable module that is only required, without the vulnerable function being called, is not reported |
| `make security-frontend` | `npm audit --omit=dev --audit-level=high` | A dependency that ends up in the shipped bundle has a high or critical advisory |
| `make security-secrets` | [gitleaks](https://github.com/gitleaks/gitleaks) over the git history of every branch and tag, except the built documentation on `gh-pages` | A commit contains something that looks like a key, token or password |

`make install-security-tools` installs govulncheck and gitleaks at the
versions CI uses (`make install-deps` includes it). `make security-go` also
needs `jq` and a C compiler, because it scans the PKCS#11 build as well.

When a check fails:

- **A Go or npm vulnerability**: update the dependency. If no fixed
  version exists yet and the vulnerable code cannot be reached in a
  harmful way, add the identifier to `.govulncheck-allow` with a reason and
  a date. After that date the check fails again, so the exception is looked
  at once more.
- **A secret**: if it is real, revoke and replace it first; removing it
  from the file does not remove it from the history. If it is a
  placeholder or a test value, add the fingerprint that gitleaks prints to
  `.gitleaksignore`. Files that cannot hold a secret (the built bundle,
  generated code, lock files) are left out in `.gitleaks.toml`.

## Formatting

```bash
make fmt     # go fmt ./... in server/ and agent/
```

gofmt and goimports are also enforced by golangci-lint, so unformatted code
fails the lint job.

## Frontend checks

Run these in `server/web/frontend/` after `npm install` (or `npm ci`).

### Typecheck

```bash
npm run typecheck    # tsc --noEmit
```

webpack builds the UI through `babel-loader` with
`@babel/preset-typescript`, which removes type annotations without checking
them. A type error therefore does not break `npm run build` or `npm run dev`.
`tsc --noEmit` is the only real typecheck, and CI runs it before the build.

### Accessibility lint

```bash
make lint-frontend   # npm run lint: eslint "src/**/*.{ts,tsx}"
```

`server/web/frontend/eslint.config.mjs` enables the recommended rules of
`eslint-plugin-jsx-a11y` only. It is an accessibility gate, not a general
style linter. CI does not run it yet, so run it yourself for UI changes. The
UI targets WCAG 2.2 Level AA; see [Frontend](frontend.md).

### Design-token guardrail

```bash
make check-frontend-tokens
```

`scripts/check-frontend-tokens.sh` is a plain shell script (no Node needed)
with two rules for `server/web/frontend/src`:

1. Legacy PatternFly 5 variables (`--pf-v5-*`) are banned outright in
   `.ts`, `.tsx` and `.css` files. PatternFly 6 uses `--pf-t--*` and
   `--pf-v6-*`.
2. Raw hex color literals in `.ts` and `.tsx` files (excluding
   `src/generated/`) are ratcheted against `scripts/frontend-hex-baseline.txt`.
   The count per file and value may go down but not up. `bor-theme.css`,
   where the design tokens are defined, is exempt.

If you remove hex literals, the script passes and suggests refreshing the
baseline. After an intentional, reviewed change, regenerate it:

```bash
scripts/check-frontend-tokens.sh --update
```

### Component tests

```bash
make test-frontend   # npm test: vitest run
```

Component tests use [Vitest](https://vitest.dev) with
[Testing Library](https://testing-library.com) and run in jsdom, without
a browser or a server. `make test` does not run them, because it needs
no Node installation.

- A test file sits next to the component it tests and is named
  `<Component>.test.tsx`. The webpack build never includes it.
- Import `describe`, `it`, `expect` and `vi` from `vitest`; there are no
  globals.
- Find elements the way a user or a screen reader does: by role and
  accessible name (`getByRole("button", { name: "Bind anyway" })`), not
  by CSS class. A test that cannot find a control by its name has found
  an accessibility problem.
- Replace the API client with `vi.mock("../apiClient/...")`; a test never
  talks to a server.
- `src/testSetup.ts` unmounts the rendered components after every test.

The suite covers the conflict warning of bindings
(`BindingConflictGuard.test.tsx`) and of the import preview
(`ImportReportModal.test.tsx`). Other UI changes are verified by the
typecheck, the lints above, and by checking them in a browser.

## Verify UI changes in a browser

1. Start PostgreSQL and the server as described in
   [Development environment](setup.md#run-the-server), with
   `BOR_ADMIN_PASSWORD` set so you know the `admin` password.
2. Rebuild the bundle (`npm run build`, or keep `npm run dev` running) and
   restart `make run-server`. The bundle is embedded at compile time, so a
   server that was started before the rebuild keeps serving the old UI.
3. Open `https://localhost:8443`, accept the self-signed certificate and log
   in as `admin`.
4. Check the change in both light and dark themes, with the keyboard only,
   and at a narrow window width.

For scripted checks you can log in with curl. Authentication uses cookies:
`bor_session` (HttpOnly) carries the session and `bor_csrf` must be echoed in
the `X-CSRF-Token` header on state-changing requests.

```bash
curl -sk -c jar.txt -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"a-local-dev-password"}' \
  https://localhost:8443/api/v1/auth/login
```

Use a fresh database or delete the test objects you created when you are
done, so that test data and the development admin password do not linger.
