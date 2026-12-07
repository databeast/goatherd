# Commands

Every command and flag of `standalone`, `svg`, `mapper`, `mapper reports`, `mapper inventory` and `collector`, with each flag's type and default, and exit status.

Names, types and defaults are taken from the `--help` output of the built binary.

Types are as `--help` prints them. A flag with no type is a boolean and may be written `--flag` or `--flag=false`. A `strings` flag takes a value and may be repeated.

`--server` and `--span` default to `false`, which leaves the mode to detection; `--server=false` is the same as omitting it. Giving both flags is rejected, even with `=false`.

## Global flags

This flag is accepted by every command.

| Flag | Type | Default | Description |
|---|---|---|---|
| `-h`, `--help` | bool | `false` | Show help for the command. |

## `standalone`

Infers downstream IPv4 prefixes from a local capture or a pcap file.

```
goatherd standalone [flags]
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--evidence` | bool | `false` | Include full diagnostic evidence instead of the summary report. |
| `--format` | string | `json` | Report format: `json`, `jsonld` or `text`. |
| `-h`, `--help` | bool | `false` | Help for `standalone`. |
| `--interface` | string | `eth0` | Live capture interface. |
| `--local-subnet` | strings | none | Server mode: an IPv4 subnet of the capture host's own segment whose clients are not analyzed. Repeatable. |
| `--max-hops` | uint8 | `6` | Maximum prior hops for a TTL estimate. |
| `--pcap` | string | none | Read an Ethernet pcap file instead of live capture. |
| `--server` | bool | `false` (detect) | The capture was taken on a server that only sees its own clients. When unset, goatherd detects this. |
| `--span` | bool | `false` (detect) | The capture was taken on a span link toward an upstream gateway. When unset, goatherd detects this. |
| `--upstream-mac` | string | none | Use this upstream MAC instead of detecting it. With `--server`, the capture host's MAC. |

Example:

```
goatherd standalone --pcap capture.pcap --format text
```

## `svg`

Renders a standalone JSON-LD summary as SVG on standard output.

```
goatherd svg [report.jsonld|-] [flags]
```

The argument is the path of a JSON-LD report. Standard input is read when no file or `-` is given. The only flag is `-h`, `--help`.

Example:

```
goatherd standalone --pcap capture.pcap --format jsonld | goatherd svg > report.svg
```

## `mapper`

Runs a central discovery coordinator.

```
goatherd mapper [flags]
goatherd mapper [command]
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--evidence` | bool | `false` | Write full diagnostic evidence at shutdown. |
| `-h`, `--help` | bool | `false` | Help for `mapper`. |
| `--listen` | string | `127.0.0.1:8432` | Coordinator listen address. |
| `--tls-ca` | string | none | PEM certificate authority file. |
| `--tls-cert` | string | none | PEM certificate file. |
| `--tls-key` | string | none | PEM private key file. |

Subcommands: [`mapper reports`](#mapper-reports) and [`mapper inventory`](#mapper-inventory).

## `mapper reports`

Retrieves coordinator reports.

```
goatherd mapper reports [flags]
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--coordinator` | string | none | Coordinator `host:port`. |
| `--evidence` | bool | `false` | Retrieve full diagnostic evidence instead of summaries. |
| `-h`, `--help` | bool | `false` | Help for `reports`. |
| `--tls-ca` | string | none | PEM certificate authority file. |
| `--tls-cert` | string | none | PEM certificate file. |
| `--tls-key` | string | none | PEM private key file. |

## `mapper inventory`

Retrieves consolidated address evidence.

```
goatherd mapper inventory [flags]
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--coordinator` | string | none | Coordinator `host:port`. |
| `-h`, `--help` | bool | `false` | Help for `inventory`. |
| `--tls-ca` | string | none | PEM certificate authority file. |
| `--tls-cert` | string | none | PEM certificate file. |
| `--tls-key` | string | none | PEM private key file. |

## `collector`

Streams captured observations to a coordinator.

```
goatherd collector [flags]
```

| Flag | Type | Default | Description |
|---|---|---|---|
| `--capture-point` | string | none | Unique capture point name. |
| `--coordinator` | string | none | Coordinator `host:port`. |
| `-h`, `--help` | bool | `false` | Help for `collector`. |
| `--interface` | string | `eth0` | Live capture interface. |
| `--local-subnet` | strings | none | Server mode: an IPv4 subnet of the capture host's own segment whose clients are not analyzed. Repeatable. |
| `--max-hops` | uint8 | `6` | Maximum prior hops for a TTL estimate. |
| `--pcap` | string | none | Read an Ethernet pcap file instead of live capture. |
| `--server` | bool | `false` (detect) | The capture was taken on a server that only sees its own clients. When unset, goatherd detects this. |
| `--span` | bool | `false` (detect) | The capture was taken on a span link toward an upstream gateway. When unset, goatherd detects this. |
| `--tls-ca` | string | none | PEM certificate authority file. |
| `--tls-cert` | string | none | PEM certificate file. |
| `--tls-key` | string | none | PEM private key file. |
| `--upstream-mac` | string | none | Use this upstream MAC instead of detecting it. With `--server`, the capture host's MAC. |

## Exit status

| Situation | Exit status | Output |
|---|---|---|
| Success | 0 | Report on standard output |
| Invalid flag or flag value, for example `--format xml` or a multicast `--upstream-mac` | 1 | `Error: ...` and usage on standard error. Nothing is read or captured. |
| `standalone`: the capture cannot be opened or read, including an unsupported link type | 1 | Error on standard error. The report on standard output has `capture.status` `failed`, `capture_error` and `inference_error`. |
| `standalone`: the capture was read but no report can be inferred, for example no or tied gateway candidates | 0 | Report on standard output with `capture` and `inference_error` only |
| `svg`: input is not a complete JSON-LD summary report | 1 | Error on standard error, nothing on standard output |
| `mapper`: cannot listen, or the server fails | 1 | Error on standard error |
| `mapper` stopped with SIGINT or SIGTERM | 0 | Shutdown dump of all reports on standard output |
| `mapper reports`, `mapper inventory`: connection, TLS or transfer failure | 1 | Error on standard error. Output already written is partial. |
| `collector`: capture failure, registration rejected or stream failure | 1 | Error on standard error |

A script must check for `inference_error` as well as the exit status.
