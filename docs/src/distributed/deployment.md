# Deploying a coordinator and sensors

Building a coordinator and sensor pair with `make deploy`, starting them, and retrieving reports from the coordinator.

## Requirements

`make deploy` needs a Linux host with Docker and GNU Make. The build runs inside a container, so you do not need Go or libpcap on the host.

## Build the deployment

Set `COORDINATOR_HOST` to the exact DNS name or IP address the sensors will use to reach the coordinator:

```sh
make deploy COORDINATOR_HOST=coordinator.example
```

The coordinator certificate is issued for that name. Sensors verify it, so a connection to any other name or address fails certificate verification. If you leave `COORDINATOR_HOST` unset, the Makefile uses the build host's fully qualified hostname (`hostname -f`) and falls back to `hostname`. That value is only correct if sensors reach the coordinator by that name. The build rejects a value that is neither a valid IP address nor a valid DNS name.

The target builds a `goatherd-deployment-builder` image, then runs it with the current user's ID, a temporary in-memory work area and `build/deployment` mounted as the output directory. It produces two static Linux binaries:

| File | Role | Can run |
|---|---|---|
| `build/deployment/goatherd-coordinator` | Server identity | `mapper` (the coordinator) |
| `build/deployment/goatherd-sensor` | Client identity | `collector`, `mapper reports`, `mapper inventory` |

A binary refuses to use the other role's identity. For example, the sensor binary cannot run `mapper --listen`, and the coordinator binary cannot run `collector`.

### Output directory

`build/deployment` is created with mode 700 and must not already exist. This stops a new build from silently replacing a deployment that is in use. Remove the old directory before rebuilding. A build that fails part-way can leave an incomplete `build/deployment`, which also has to be removed before retrying.

### Credential lifetime

Each build generates a new certificate authority and new credentials. Certificates are valid for 30 days after the build, with one hour of allowance for clock skew. After that, connections fail and a new pair must be built and distributed. The CA private key is not kept. All sensors built from one deployment share a single client identity.

## Run the coordinator

On the coordinator host:

```sh
build/deployment/goatherd-coordinator mapper --listen 0.0.0.0:8432
```

The `--listen` default is `127.0.0.1:8432`, which only accepts local connections. Use a bind address that remote sensors can reach. Pass `--evidence` to write full diagnostic evidence at shutdown.

## Run a sensor

On each capture host:

```sh
./goatherd-sensor collector --coordinator coordinator.example:8432 \
  --capture-point sensor-1 --interface eth0
```

Give each sensor its own `--capture-point` name. Use `--pcap capture.pcap` in place of `--interface` to stream a recorded capture. Live capture needs privilege: run as a privileged user or grant the capability on the sensor host:

```sh
sudo setcap cap_net_raw=ep ./goatherd-sensor
```

See [Live capture](../getting-started/live-capture.md) for the details and the scope of that capability. The collector also accepts `--upstream-mac` and `--max-hops`, as in standalone mode.

## Retrieve reports

The sensor binary carries a client identity and can query the coordinator:

```sh
build/deployment/goatherd-sensor mapper reports --coordinator coordinator.example:8432
build/deployment/goatherd-sensor mapper inventory --coordinator coordinator.example:8432
```

The coordinator also writes its reports to standard output when it receives Ctrl+C or SIGTERM. Reports and inventory are described in [Reports and inventory](reports-and-inventory.md).

## Handle the binaries as secrets

Both binaries contain a private key. See the cautions in [TLS credentials](tls.md).

## Without Docker or without embedded credentials

`make build` and `make static` produce binaries with no embedded credentials. They need explicit PEM files, described in [TLS credentials](tls.md).
