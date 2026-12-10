# PQ devnet image and Kurtosis network

Tooling for the PQ (post-quantum) devnet prototype, consensus-specs
`66f143ec87da07452e3059b0954584014043125e` (pq-devnet-2: preregistrations
that expire by epoch, committee counts that rotate; and as on pq-devnet-1,
staggered aggregators and VRF leaves that commit to secrets).

- `Dockerfile`: an image with the beacon node, which signs with leanXMSS and
  proves and verifies PQ signature aggregates with leanVM in its own process.
  `beacon_chain/pq/leanxmss_ffi` pins leanVM to the `bindings-v0.19.2` tag:
  all clients of a devnet have to be on compatible leanVM versions, as
  proofs of an incompatible one do not verify (those of `bindings-v0.19.0`
  and `bindings-v0.19.2` verify with either). Building needs Rust 1.99 or
  later. The beacon node is the host build.
- `build-image.sh`: builds `nimbus-eth2/pq-devnet-1`. Run `make nimbus_beacon_node`
  first, then either the script or, from the repository root,
  `docker build -f docker/pq-devnet/Dockerfile -t nimbus-eth2/pq-devnet-1 .`.
  The host build targets the host CPU (`-march=native`); build the node with
  `NIMFLAGS="-d:disableMarchNative"` for an image to run elsewhere. Such a
  build still needs AVX2 on x86-64 for the leanXMSS code, which is several
  times slower without it; the node says so at startup on a CPU that lacks
  it, and `-d:leanXmssRustFlags=...` sets other Rust compiler flags. The
  prover picks the fastest of its variants that the CPU supports when the
  node starts; `--pq-prover-threads` sets its number of threads, one per
  physical core by default.
- `network.yaml`, `launch.sh`: a single-client devnet (geth, 2 x 32
  validators inside the beacon nodes, mainnet preset, PQ at genesis, Heze
  disabled) on the pinned ethereum-package.

`network.yaml` pins a genesis generator image that hashes all 2**31 leaves of
the VRF tree with keccak256; for pq-devnet-1 it has to be one built with
eth-beacon-genesis `d1a8253d` or later, whose leaves commit to secrets. The beacon node hashes the leaves of the first 2**20 slots
only and takes the rest of each tree from the precomputed states of
`--vrf-state-url`, which `network.yaml` points at the states of the default
mnemonic in the ethereum-package. Without them, or with an older genesis
generator image, validators cannot propose; the startup log says which. A
download that fails is tried again, after 15 seconds and then after pauses
that double up to 5 minutes, until it succeeds.

`--xmss-cache-url` likewise points at precomputed XMSS trees of the default
mnemonic, 14696 bytes per validator index: the top tree of a key and the
bottom trees of its first attestations and slot duties. The node fetches the
records of its own validators with range requests and loads their keys in
milliseconds; a key whose record is missing or does not match it has its
trees hashed at startup, which takes a few seconds per key on all cores.
Without the option, the node looks for the caches in the `.xmss` file beside
the `.vrf` file of `--vrf-state-url`, where the devnet tooling publishes them.

Those files hold the trees a key signs with at the start of the network. A
key moves to another bottom tree for its slot duties at slot 4096 and every
8192 slots from there, and the node builds that tree 128 epochs ahead, in the
background. The trees a node has hashed or built are written to
`pq_tree_cache.bin` in the validators directory, once built and when the node
stops, and are read from it when the node starts again: a restart then takes
no hashing. The file holds no secret and can be deleted; it has to be on
storage that outlives the container for a restart to find it. Without it, a
node that starts after slot 4096 builds the current bottom tree of every key
before its validators do any duty, several seconds per key on all cores. A
VRF tree of the file that does not lead to the VRF tree state of its key is
hashed again, and the file is written anew.

XMSS signatures are made in the threads of `--num-threads`: a signature
takes about 100 ms, and a node with 625 validators makes some 40 per slot.
With the 4 threads that the ethereum-package sets, that is a second of work
per slot beside the event loop; a node with a few thousand validators wants
more threads. The time goes to hashing, which a signature cannot start on
before the block it attests to is known: on machines with AVX-512, a build
with `-d:leanXmssRustFlags="-C target-cpu=x86-64-v4"` makes a signature take
about 70 ms.

The node signs its attestations as soon as the block of the slot is imported
and broadcasts them half a second after it, when nearly all peers have the
block. For a slot it proposes in, it asks the execution client for the payload
and merges the proofs of the attestations of the block a second and a half
before the slot starts, and broadcasts the block in the first tenth of a
second of the slot.

The aggregators of a committee take turns in the order of its aggregation
committee: the one at position `p` proves the attestations it has 40% + 5% x
`p` into the slot and broadcasts its aggregate at 60% + 5% x `p`, unless an
aggregate it received by then has all of its attesters. The aggregators that
a node has in one committee share a proof, which is made again for a later
one when attestations have come in since. An aggregate that a validator
client signs is held by the node until the turn of its aggregator. An
aggregate whose attesters are all in one already seen is ignored before its
proof is verified.

Proposer and attester slashings are validated on their gossip topics and on
the pool endpoints of the REST API, and go into the next block the node
proposes. As on other networks, a node stops (exit code 198) when a slashing
names one of the validators it runs. Bids of builders are validated and passed
on, but a proposal always carries the payload of the node's own execution
client.

`X_MAX_COMMITTEE_COUNT_PER_SLOT` of the network config caps the committees of
a slot below the preset, for a devnet that wants fewer, larger committees.
`X_COMMITTEE_COUNTS`, as in `[16, 8, 4, 2, 1]`, sets the committee count
outright: each count of the list holds for eight epochs from genesis, and the
list starts over after the last one. The counts are distinct powers of two
within the cap, the PQ fork is at genesis, and a node refuses a genesis whose
validators cannot fill every count of the list.

On pq-devnet-2 the seeds of the PQ keys of a validator come from a mnemonic
(ERC-8517) and no longer from its BLS key, and a validator is handed to a
node as an ERC-8519 keystore, which holds its account seed. The beacon node
and the validator client load such keystores from `--validators-dir` with no
other option: a directory named `0x<leanXMSS public key>` that holds the
keystore as `keystore.json`, and its password in the file of the same name in
`--secrets-dir`. This is the layout of the `nimbus-keys` directory that the
ethereum-package makes of the output of `eth2-val-tools pq-keys`. A keystore
is refused when its `scheme` is not `leanxmss`, or when the key of its seed
is not the public key it names.

A validator of such a keystore has no BLS key. Where a validator is named by
one (log lines, the keymanager API, the slashing protection database), it has
a local name derived from its account seed, which signs nothing on a PQ
network; the `Local validator attached` line gives it next to the leanXMSS
public key. The keymanager API lists and removes these validators, it does
not import ERC-8519 keystores. A leanXMSS key must never sign at one leaf
twice: do not load a keystore in two nodes, and keep the `pq_xmss_leaves`
database of the validators directory when a keystore moves.

Validators with BLS keystores still work. `--pq-seed-mnemonic-file` names a
file with the mnemonic of their keys: the validator whose BLS key is at index
`i` of the mnemonic (ERC-2334) uses the account
`m/5326/3600/<chain ID>/0/<i>`, on the chain ID that is the
`DEPOSIT_CHAIN_ID` of the network. The node finds `i` by deriving the BLS
keys of the mnemonic from `--pq-seed-account-min` (0 by default) up to
`--pq-seed-account-max`, which takes a few milliseconds per account: give the
range of the keys of the node. The validator client takes the same options.
Without the mnemonic, the PQ keys of these validators derive from their BLS
keys as on pq-devnet-0 and pq-devnet-1.

## Measurement events

`--telemetry-events=pq,cl` makes the beacon node export the measurement
events of the [event contract](https://github.com/ethDreamer/pq-measurement-spec)
`eth.telemetry/0.6` as OTLP log records: the `pq` family (aggregates received,
validated and published, the calls of the prover, the duties of aggregators
and proposers) and the `cl` family (blocks and payload envelopes published,
received, validated and imported). `pq` or `cl` alone selects one family; the
`bandwidth` family is not there and is refused, as is any other name. Without
the option nothing is recorded or exported.

The export follows the standard variables of the environment:

```sh
export OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://otel-collector:4317
export OTEL_EXPORTER_OTLP_LOGS_PROTOCOL=grpc
export OTEL_RESOURCE_ATTRIBUTES=eth.node.id=nimbus-1
export OTEL_SERVICE_NAME=nimbus-bn
```

- `OTEL_EXPORTER_OTLP_LOGS_PROTOCOL` (or `OTEL_EXPORTER_OTLP_PROTOCOL`) is
  `grpc`, the default, or `http/protobuf`. The endpoint of the logs is used
  as it is; a general `OTEL_EXPORTER_OTLP_ENDPOINT` gets `/v1/logs` for
  `http/protobuf`.
- `..._COMPRESSION` is `gzip` or `none`, `..._TIMEOUT` a number of
  milliseconds (10000 by default), `..._HEADERS` a list of `name=value`.
- `OTEL_RESOURCE_ATTRIBUTES` has to name the node with `eth.node.id`.
  `service.instance.id` is made by the node, anew each time it starts.
- TLS is not supported: an `https://` endpoint or a certificate setting stops
  the node at startup, as does any other setting it cannot follow. Export to
  a collector that takes plain connections.

A receiver that cannot be reached does not hold up the node: records wait in
a queue of 16384, a request is sent again for up to 30 seconds, and what does
not get through is dropped and counted. The counters are on the metrics
endpoint of the node from the start, at zero:
`pq_measurement_generated_total{event}`,
`pq_measurement_dropped_total{event,reason}` and
`pq_measurement_export_errors_total` (failed calls, one per call of the
exporter whatever it carried), with
`pq_measurement_export_rejected_total` for the log records that receivers
rejected in partial acknowledgements. A request that a receiver answered,
fully or in part, is not sent again.

Aggregates are named as the contract has it for gossip: the topic, the
transport `gossipsub` and the message identifier of the gossip library, under
the rule that the `aggregate_transports` of `pq.context` declares. The node
has no other transport for aggregates.

`pq.aggregate_traffic` counts the aggregate copies that gossip delivers, in
ten buckets of 100 ms, one record for each second and aggregate topic that
the node has joined. Received copies are counted where the gossip library
hands its observers a decoded RPC message, duplicates included, with the
length of the snappy-compressed payload. Sent copies are `not_exposed`: the
gossip library has no hook where the queue of a peer takes a message. The
windows follow the monotonic clock from the start of the observer and are
labelled in UTC with the wall clock at that start plus the monotonic time
since. A window is recorded once it has closed; the one open at shutdown is
not. After the event loop was held up for more than 60 seconds, the windows
beyond those are counted in
`pq_measurement_observation_losses_total{event="pq.aggregate_traffic",reason="capacity"}`.

What is not recorded: the `origin_dispatch` of a publication, which is
`not_exposed` (the gossip library has no hook where the queue of a peer takes
a message), `pq.aggregate_receive_incomplete` (gossip
hands over whole messages), `pq.validation_batch` (aggregates are validated
one at a time), receipts of blocks and envelopes that come over
request/response or the REST API, and anything in the validator client, which
does not take the option.

The pinned ethereum-package does not load in the Kurtosis 2.1.0 packaged at
apt.fury.io/kurtosis-tech: it calls `plan.get_cluster_type()` and `GpuConfig`,
which that release lacks. `launch.sh` has not completed a run yet for that
reason.
