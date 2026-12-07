# Development

Source tree layout, running the tests, mutation testing, and building and previewing this site.

## Repository layout

The Go module lives in `src`. Run Go commands from that directory, or use the [Make targets](reference/make-targets.md) from the repository root.

| Path | Contents |
|---|---|
| `src/goatherd.go` | Program entry point. |
| `src/cmd` | Command-line commands (`standalone`, `svg`, `mapper`, `collector`) and capture mode flag handling. |
| `src/collector` | Reads ARP and IPv4 traffic from a pcap file or live interface and passes observations to a local capture point or a remote sink. |
| `src/mapper` | Keeps separate discovery state for each capture point. |
| `src/reporter` | Text, JSON, JSON-LD and SVG report output, plus capture quality summaries. |
| `src/internal/discovery` | Gateway selection, TTL and hop estimation, hierarchy construction and evidence. |
| `src/internal/subnets` | Candidate subnet calculation. |
| `src/internal/quality` | Capture health, kept separate from inferred network evidence. |
| `src/internal/coordination` | Coordinator gRPC service, protobuf definitions, inventory and TLS handling. |
| `src/internal/deploybuild` | Builds the coordinator and sensor pair used by `make deploy`. |
| `src/internal/synthetic` | Synthetic scenario generation and evaluation. |
| `src/tools/synthetic` | Command that writes synthetic captures and manifests. |
| `src/tools/synthetic-evaluate` | Command that scores a report against a truth file. |
| `docs` | This site: `book.toml` and the Markdown sources in `docs/src`. |
| `.github/workflows` | `go.yml` runs the Go tests. `pages.yml` builds and deploys this site. |
| `Makefile`, `Dockerfile` | Build, test and deployment targets. |

Building needs the Go version in `src/go.mod` and libpcap development files. See [Installation](getting-started/installation.md).

## Running tests

From the repository root:

```sh
make test     # go test ./...
make cover    # go test -cover ./...
make vet      # go vet ./...
make fmt      # go fmt ./...
```

Or directly from `src`, to select a package or test:

```sh
cd src
go test ./...
go test ./internal/subnets
go test ./internal/discovery -run TestName
```

Tests sit next to the code as `*_test.go` files. The continuous integration workflow `go.yml` runs `go test -v ./...`.

The full-population baseline test is skipped unless you ask for it, because the `hierarchy-traffic-full` fixture is large:

```sh
cd src
GOATHERD_FULL_BASELINE=1 go test ./internal/synthetic -run TestFullTrafficDiscovery
```

See the [scenario catalogue](fixtures/catalogue.md) for what that fixture contains.

## Mutation testing

[Gremlins](https://github.com/go-gremlins/gremlins) changes the code in small ways and checks that the tests notice. A change that no test detects points to a gap in the tests. The `src` module tracks Gremlins with a `tool` directive in `go.mod`, so it runs with `go tool` and needs no separate install. The first run may download dependencies.

```sh
cd src
go tool gremlins unleash ./internal/subnets --workers 1
go tool gremlins unleash --help
```

Omit the package path to test the whole module. Mutation testing takes much longer than `go test`. Add `--dry-run` to list the mutations without testing them. On Windows, a single worker avoids temporary-file cleanup errors seen with parallel runs.

From the repository root, `make mutation` runs the same command in `src`, controlled by `MUTATION_PATH` and `GREMLINS_FLAGS` ([Make targets](reference/make-targets.md#variables)):

```sh
make mutation
make mutation MUTATION_PATH=./internal/subnets GREMLINS_FLAGS="--workers 1"
```

## Building and previewing this site

The site is built with [mdBook](https://rust-lang.github.io/mdBook/). The workflow `.github/workflows/pages.yml` pins mdBook v0.5.4, so use that version locally for the same output. Install it from the [release archive](https://github.com/rust-lang/mdBook/releases/tag/v0.5.4) or with Cargo:

```sh
cargo install mdbook --version 0.5.4 --locked
```

Serve with live reload from the repository root:

```sh
mdbook serve docs
```

The default address is `http://localhost:3000`. Edits under `docs/src` trigger a rebuild.

Static build:

```sh
mdbook build docs
```

The output goes to `docs/book`, which is ignored by Git.

Pages are listed in `docs/src/SUMMARY.md`. `book.toml` sets `create-missing = false`, so a page listed in `SUMMARY.md` that does not exist fails the build. Add each new page to `SUMMARY.md`, and open it with one sentence stating what the page covers.

The workflow builds the site on every pull request that changes `docs/**` or the workflow, and deploys it from `master`. It fails on any mdBook warning or error and on any broken internal link.
