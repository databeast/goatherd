# Installation

Building a development binary with `make build` or a static Linux binary with `make static`, and what each build requires.

## Requirements

| Requirement | Needed for |
|---|---|
| Go, at the version in `src/go.mod` (currently 1.26.0) | `make build` and any `go` command run in `src` |
| libpcap development files | Building with packet capture support |
| GNU Make | The shortcuts on this page |
| Docker with BuildKit | `make static` and `make deploy` only |

On Debian or Ubuntu, install the libpcap development files with:

```sh
sudo apt-get install libpcap-dev
```

`grep '^go ' src/go.mod` gives the required version.

## Build a development executable

From the repository root:

```sh
make build
```

This runs `go build .` inside `src`, so the executable (`goatherd`, or `goatherd.exe` on Windows) is written to the `src` directory. It is a development build. Linking is left to the platform toolchain, so the result is not guaranteed to be static.

The equivalent without Make:

```sh
cd src && go build -o goatherd .
```

## Build a static Linux executable

```sh
make static
```

This builds inside Docker and exports the result to `build/goatherd`. Docker with BuildKit must be available.

- The executable has libpcap linked in, with no dynamic loader or shared-library dependencies.
- It is built for the Docker builder's native architecture.
- The build checks the ELF linkage and runs the executable in an otherwise empty container.

Two things the static build does not remove:

- Live capture still needs suitable Linux capture privileges. See [Live capture](live-capture.md).
- Clients that use TLS need a suitable CA certificate at runtime.

Binaries from `make build` and `make static` do not embed TLS credentials. The credential-embedding build for distributed capture is `make deploy`; see [Deployment](../distributed/deployment.md).

## Paths used in examples

The examples in this documentation call `goatherd` and run from the repository root, so paths such as `synthetic-data/hierarchy-traffic-dense.pcap` resolve. Put the binary on `PATH`, or substitute its location:

| Build | Binary |
|---|---|
| `make build` | `src/goatherd` |
| `make static` | `build/goatherd` |
| `make deploy` | `build/deployment/goatherd-coordinator`, `build/deployment/goatherd-sensor` |

Offline analysis of a pcap file needs no special privileges.
