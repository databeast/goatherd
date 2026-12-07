# Evaluator

Scoring a generated capture against its manifest with `synthetic-evaluate`, and what each number in the output means.

The evaluator (`src/tools/synthetic-evaluate`) runs goatherd's analysis on a synthetic pcap and compares the resulting report with the ground-truth manifest. It prints one JSON document to standard output. Capture generation and the manifest are described in the [scenario catalogue](catalogue.md).

## Running it

```sh
go build -o /tmp/synthetic-evaluate ./tools/synthetic-evaluate   # run from the src directory
/tmp/synthetic-evaluate \
  -pcap  /tmp/fixtures/hierarchy-traffic-dense.pcap \
  -truth /tmp/fixtures/hierarchy-traffic-dense.truth.json > /tmp/dense.evaluation.json
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `-pcap` | string | none | Generated Ethernet pcap. Required. |
| `-truth` | string | none | Matching ground-truth JSON. Required. |
| `-max-hops` | uint | `6` | Maximum prior hops for a TTL estimate. Must not exceed 255. |

Without `-pcap` and `-truth` the command stops with `specify -pcap and -truth`.

The evaluator first checks that the capture and manifest belong together: the selected upstream MAC, the forwarded packet count, the sources behind each previous hop with their packet counts, and the observed TTL counts must all agree. If they do not, it stops with `capture does not match truth` and a reason, and prints no metrics.

`-max-hops` has the same meaning as for `standalone`. The synthetic hierarchies reach six prior hops, so a lower value will not recover the deeper layers.

## Output

### Identification

| Field | Meaning |
|---|---|
| `scenario` | Scenario name from the manifest. |
| `definition` | A fixed text defining how the hierarchy results are compared. |

### Host and subnet counts

| Field | Meaning |
|---|---|
| `configured_hosts` | Hosts in the manifest. |
| `observed_hosts` | Configured hosts that sent at least one packet. |
| `silent_hosts` | Configured hosts with zero packets. They cannot be observed. |
| `configured_subnets` | Distinct configured subnets. |
| `active_subnets` | Configured subnets with at least one observed host. |

### Overall evidence tree

The overall evidence tree is the per-bit prefix tree built from every observed source address. It is a diagnostic structure, described in [The prefix tree](../inference/prefix-tree.md).

| Field | Meaning |
|---|---|
| `unique_overall_evidence_tree_candidates` | Distinct prefixes appearing as nodes in the tree, including single-host leaves. |
| `evidence_candidates_equal_configured_subnet` | Tree nodes whose prefix equals a configured subnet exactly. |
| `exact_overall_evidence_tree_subnets` | Configured subnets that appear as a node in the tree. |

### Address coverage

These compare the address space covered by the hierarchy's subnet and host nodes with the configured subnets. Overlapping ranges are merged before counting.

| Field | Meaning |
|---|---|
| `hierarchy_leaf_ipv4_addresses` | IPv4 addresses covered by hierarchy `subnet` and `host` nodes. |
| `configured_subnet_ipv4_addresses` | IPv4 addresses covered by the configured subnets. |
| `hierarchy_leaf_addresses_outside_configured_subnets` | Addresses covered by the hierarchy but outside every configured subnet. The hierarchy can cover more than is configured because a posited prefix may be wider than the real one. |

### `subnet_hierarchy`

This block scores the [subnet hierarchy](../user-guide/subnet-hierarchy.md) against the configured subnets and routes. A hierarchy node matches a configured prefix by *source set* when it sits at the same depth and contains exactly the observed sources of that prefix. Its prefix may be narrower than the configured one, because only observed addresses are evidence. An *exact prefix* match additionally requires the same CIDR.

| Field | Meaning |
|---|---|
| `nodes` | Total hierarchy nodes reported. |
| `merged_sibling_nodes` | Nodes that match no configured prefix but hold exactly the sources of two or more sibling configured prefixes. These are same-depth networks the model cannot separate. They are a loss of resolution, not a claim that something absent exists. |
| `false_positive_nodes` | Nodes that match neither a configured prefix nor a union of siblings. |
| `nat_lead_addresses` | Addresses reported as [NAT leads](../inference/nat.md) across the hierarchy. |
| `nat_lead_addresses_with_translated_sources` | NAT lead addresses that the manifest marks as a translated source. |
| `depths` | One entry per depth (below). |
| `contiguous_depths_fully_recovered_from_top` | How many consecutive depths, starting from the shallowest, have every configured prefix matched by source set. Counting stops at the first depth with a miss. |

Each `depths` entry holds:

| Field | Meaning |
|---|---|
| `depth` | Number of prior hops. A configured prefix is placed at the shallowest depth of its observed sources. |
| `configured_prefixes_with_observed_sources` | Configured subnets and routed prefixes at this depth that have at least one observed source. |
| `source_set_matches` | Of those, how many have a hierarchy node at this depth with exactly the same sources. |
| `exact_prefix_matches` | Of those, how many have a node with the identical prefix. |

### Depth accuracy

`depths` at the top level (not inside `subnet_hierarchy`) checks hop estimation. There is one entry per true depth.

| Field | Meaning |
|---|---|
| `actual_prior_hops` | True number of prior hops, from the manifest path. |
| `observed_hosts` | Observed hosts at that depth. |
| `packets` | Packets those hosts sent. |
| `packets_in_correct_reported_depth` | Packets that the report places in the layer for the true depth, matched by observed TTL. Equal to `packets` when every packet was assigned to its true depth. |

### Per-subnet results

`subnets` has one entry per configured subnet:

| Field | Meaning |
|---|---|
| `configured_subnet` | The subnet. |
| `configured_hosts` | Hosts configured in it. |
| `observed_hosts` | Hosts that sent traffic. |
| `exact_overall_evidence_tree_candidate` | Whether the subnet appears as a node in the overall evidence tree. |

## One controlled sample

The figures below come from one run on the generated `hierarchy-traffic-dense` fixture. They describe how goatherd behaved on that single synthetic network, whose subnets, depths and populations were chosen by the fixture author. They are not an accuracy claim for real networks.

| Metric | Value |
|---|---|
| Configured and observed hosts | 640 and 640 |
| Configured subnets, active subnets | 40 and 40 |
| Configured subnets that are evidence-tree nodes | 40 of 40 |
| Distinct evidence-tree candidates | 1,279 |
| Hierarchy leaf addresses, configured addresses, outside configured | 292,288, 285,440, 6,848 |
| Hierarchy nodes, merged-sibling nodes, false positives | 36, 5, 0 |
| Contiguous depths fully recovered from the top | 1 |
| Packets in correct depth | all, at each of depths 1 to 6 |

Source-set matches by depth in that run:

| Depth | Configured prefixes | Source-set matches | Exact prefix matches |
|---|---|---|---|
| 1 | 4 | 4 | 2 |
| 2 | 10 | 9 | 5 |
| 3 | 20 | 10 | 6 |
| 4 | 23 | 8 | 3 |
| 5 | 6 | 2 | 1 |
| 6 | 2 | 2 | 1 |

The sample shows the pattern the metrics are designed to expose. Hop estimation was correct for every packet, and every configured subnet was visible in the evidence tree. The hierarchy matched fewer configured prefixes at deeper layers, with several merged siblings and a wider covered address range than was configured. Sibling networks at the same depth with no distinguishing traffic cannot be separated.

The `hierarchy-traffic-full` fixture, with every usable address active, gave the same hierarchy node counts in a single run (36 nodes, 5 merged siblings, 0 false positives), which suggests that in this model more traffic from the same subnets did not change the grouping. It is likewise one sample.
