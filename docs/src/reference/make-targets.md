# Make targets

Every target in the repository `Makefile` and the variables that change how they run. Run all targets from the repository root.

`make` with no target runs `help`, which prints a short summary.

## Targets

| Target | What it does | Requires |
|---|---|---|
| `help` | Prints the target summary. This is the default goal. | |
| `build` | Runs `go build .` in `src`. The executable `goatherd` is written to `src`. | Go, libpcap development files |
| `static` | Builds the Docker `static-export` stage and writes the result to `build`. The static Linux executable is `build/goatherd`. | Docker |
| `deploy` | Builds a coordinator and sensor pair with freshly generated credentials embedded. Output goes to `build/deployment`. | Docker, Linux user ID mapping, `COORDINATOR_HOST` |
| `capture-grant` | Runs `setcap cap_net_raw=ep` on `CAPTURE_BINARY`. | Linux, privilege to set file capabilities |
| `capture-status` | Runs `getcap -v` on `CAPTURE_BINARY` and shows its file capabilities. | Linux |
| `capture-revoke` | Runs `setcap -r` on `CAPTURE_BINARY` and removes its file capabilities. | Linux, privilege to set file capabilities |
| `test` | Runs `go test ./...` in `src`. | Go |
| `cover` | Runs `go test -cover ./...` in `src` and prints per-package coverage. | Go |
| `vet` | Runs `go vet ./...` in `src`. | Go |
| `fmt` | Runs `go fmt ./...` in `src`, which rewrites files in place. | Go |
| `mutation` | Runs `go tool gremlins unleash` with `MUTATION_PATH` and `GREMLINS_FLAGS` in `src`. | Go |

### `deploy`

`deploy` builds the `deployment-builder` Docker stage, tags it `goatherd-deployment-builder`, and runs it as your own user ID and group ID. The container receives `COORDINATOR_HOST` from the environment and writes two files to `build/deployment`:

- `goatherd-coordinator`
- `goatherd-sensor`

The target creates `build/deployment` with mode `700` using `mkdir`, without `-p`. If the directory already exists, the target stops with an error. Move or remove the old directory. Both files embed private keys, so handle them as secrets. See [Deployment](../distributed/deployment.md) and [TLS](../distributed/tls.md).

### `capture-grant`, `capture-status` and `capture-revoke`

These three targets act on the file named by `CAPTURE_BINARY`. `CAPTURE_BINARY` defaults to `build/goatherd`, the output of `make static`. To act on the binary from `make build`, pass its path:

```
make capture-grant CAPTURE_BINARY=src/goatherd
```

`capture-grant` and `capture-revoke` normally need root, for example through `sudo make capture-grant`. See [Live capture](../getting-started/live-capture.md) for the scope of `CAP_NET_RAW`.

## Variables

Every variable can be set on the command line (`make target VAR=value`) or in the environment, because the Makefile assigns them with `?=`.

| Variable | Default | Used by | Purpose |
|---|---|---|---|
| `GO` | `go` | `build`, `test`, `cover`, `vet`, `fmt`, `mutation` | Go command to run. |
| `DOCKER` | `docker` | `static`, `deploy` | Docker command to run. |
| `CAPTURE_BINARY` | `build/goatherd` | `capture-grant`, `capture-status`, `capture-revoke` | Path of the executable whose file capabilities are changed or shown. |
| `COORDINATOR_HOST` | Output of `hostname -f`, or `hostname` if that fails | `deploy` | DNS name or IP address that sensors use to reach the coordinator. It is exported to the container and is the host name the generated server certificate is issued for. |
| `MUTATION_PATH` | `.` | `mutation` | Package path passed to Gremlins. |
| `GREMLINS_FLAGS` | `--workers 1` | `mutation` | Extra flags passed to Gremlins. Setting this replaces the default, so include `--workers` if you still want it. |

The default for `COORDINATOR_HOST` is the build machine's own name, which is often not reachable from the sensors. Set it explicitly:

```
make deploy COORDINATOR_HOST=coordinator.example.net
```

Run a narrower mutation test:

```
make mutation MUTATION_PATH=./internal/subnets
```
