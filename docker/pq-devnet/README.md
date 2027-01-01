# PQ devnet image and Kurtosis network

Tooling for the PQ (post-quantum) devnet prototype, consensus-specs `v1.7.5`
with the core size sweep of
[orb-devnet-2](https://notes.ethereum.org/@ethpandaops/orb-devnet-2)
(commit `3da78e0f1886539ed991758d1f278d6370a19f4d`). All of it is the Izar fork (`specs/izar`), which follows Heze:
XMSS keys with execution addresses and sweep thresholds in place of withdrawal
credentials, a maximum effective balance of 8192 ETH, no sync committee, and
the attesting sets of a core and an orbit (EIP-8558) with one XMSS signature
per attester. The separate `pq` feature fork of earlier versions of the specs
is part of Izar since: a network config has `IZAR_FORK_VERSION` and
`IZAR_FORK_EPOCH`, and `PQ_FORK_*` is gone. The devnet has all forks at
genesis. Attester slashings are disabled from
`ATTESTER_SLASHINGS_DISABLED_EPOCH` (EIP-8560), which is 0 on the devnet: a
config that leaves it out has that of the preset, 501248 for mainnet. The
database of a node that ran an earlier version of this branch cannot be used.
The branch of orb-devnet-1 is `orb-devnet-1`, that of
orb-devnet-0 (PQ, with the migration, at genesis on leanVM 0.24) is
`orb-devnet-0`, and that of pq-devnet-2 is `pq-devnet-2`.

- `Dockerfile`: an image with the beacon node, which signs and verifies with
  leanXMSS in its own process. `beacon_chain/pq/leanxmss_ffi` pins
  `eth-xmss-vrf` to the revision that the devnet names
  (`9fecc3ce987f890132b48a9708e29dfa5fb3d0dd`, v0.7.0). Its public keys,
  signatures and leanVRF proofs are those of leanVM 0.25, which it replaces:
  40-byte public keys of the public parameter followed by the root,
  2264-byte signatures with big-endian leaf indices, leanVRF over SHAKE256.
  Building needs Rust 1.88 or later. The beacon node is the host build.
- `build-image.sh`: builds `nimbus-eth2/orb-devnet-2`. Run `make nimbus_beacon_node`
  first, then either the script or, from the repository root,
  `docker build -f docker/pq-devnet/Dockerfile -t nimbus-eth2/orb-devnet-2 .`.
  The image of the devnet itself, `ethpandaops/nimbus-eth2:orb-devnet-2`, is
  built from this branch by ethpandaops.
  The host build targets the host CPU (`-march=native`); build the node with
  `NIMFLAGS="-d:disableMarchNative"` for an image to run elsewhere. Such a
  build still needs AVX2 on x86-64 for the leanXMSS code, which is several
  times slower without it; the node says so at startup on a CPU that lacks
  it, and `-d:leanXmssRustFlags=...` sets other Rust compiler flags.
- `network.yaml`, `launch.sh`: still the interop network of orb-devnet-0:
  the `pq-orb` ethereum-package takes PQ at genesis only and has no Izar
  fork, so it cannot run orb-devnet-2 yet, and a config
  without `IZAR_FORK_EPOCH` is refused by this branch. Run them with
  `nimbus-eth2/orb-devnet-0` built from the `orb-devnet-0` branch. They
  describe the interop network of orb-devnet-0 on the
  pinned `pq-orb` ethereum-package: Lodestar, Lighthouse, Prysm, Teku at
  their `orb-devnet-0` images and Nimbus, each with geth and 32 validators,
  mainnet preset, Gloas, Heze and PQ at genesis, validators of two tiers of
  balance with `CORE_SIZE` 64 and `ORBIT_SIZE` 16 (the devnet keeps the
  7168 and 1024 of the spec for its 24000 validators). PQ follows Heze: a
  network that schedules PQ schedules Heze at or before it, and the package
  takes PQ at genesis only.

A leanXMSS key is one tree of 2**32 leaves and a leanVRF key one of 2**32
slots, but a key covers a range of them only: the leaves it signs at and the
slots it reveals RANDAO for. A range of leaves starts at 0 and its length is a
power of two, the lifetime of the key. The public key and the VRF root depend on the
range, so every client of a network has to derive its keys over the ranges
the genesis tooling used. `eth2-val-tools pq-keys` writes them to
`<name>.json` (`xmss_leaves` and `vrf_slots`, each `first:last`) beside the
caches of the keys, `<name>.xmss` and `<name>.vrf`, one record per account
of the mnemonic.

`--xmss-cache-url` and `--vrf-cache-url` point at those caches, a local path
or an `http(s)` URL; one of them is enough, the other files are found beside
it. The node reads the ranges from `<name>.json`, fetches the records of its
own validators with range requests and loads their keys in milliseconds: an
XMSS record holds the nodes of the tree at level 13 over the range of the
key (168 bytes for 65536 leaves), a VRF record the root and one layer of
the tree (41008 bytes for 2**20 slots). A key whose record is missing or
does not match it has its trees hashed at startup, about a second per key on
all cores for the ranges of a devnet. `--pq-xmss-leaves` and
`--pq-vrf-slots` (`first:last`, or `full`) give the ranges without the
files; without either, the node cannot derive PQ keys and says so.

The keys a node has loaded or hashed are written to `pq_tree_cache.bin` in
the validators directory, and are read from it when the node starts again: a
restart then takes no hashing. The file holds no secret and can be deleted;
it has to be on storage that outlives the container for a restart to find
it. A record of the file that does not match the key of its validator, or
that covers other ranges, is hashed again, and the file is written anew.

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
block. For a slot it proposes in, it asks the execution client for the payload a
second and a half before the slot starts, and broadcasts the block in the
first tenth of a second of the slot.

Attestations are not aggregated (EIP-8558): a node keeps the single
attestations it receives on the attestation subnets. A proposer makes the
attestations of its block from them, one per attestation data with a
signature for each attester, those that earn a new flag first, within the
signatures that a block holds, of which at most
`MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK` are of the orbit. The attesting
set of an epoch, its core of validators of the highest effective balance and
its orbit of `ORBIT_SIZE` drawn from the rest, is computed `ATTESTING_SET_EPOCHS` ahead; its members
are the active validators of the epoch for duties, rewards and
justification, which counts the votes of the core.

With `CORE_SIZE_CYCLE_EPOCHS` at 1 the core has `CORE_SIZE` validators, who
enter it within a churn. Above 1 the network measures core sizes: the core
grows from `CORE_SIZE` to `CORE_SIZE_MAX` in that many levels of equal steps
and starts over, and each level selects a new core, without the churn, and
keeps it for `CORE_SIZE_HOLD_EPOCHS`. On orb-devnet-2 that is 4096 to 19456
validators in 16 levels of 2 epochs, so 160 to 640 votes are due in a slot.
These are the values of the mainnet preset of this branch. Building with
`-d:izarCoreSizeSweep=false` selects those of `v1.7.5`, a core of 5120, which
`make consensus_spec_tests_mainnet` does because the reference tests of the
release have them. Never run such a build on the devnet.

Proposer and attester slashings are validated on their gossip topics and on
the pool endpoints of the REST API, and go into the next block the node
proposes. As on other networks, a node stops (exit code 198) when a slashing
names one of the validators it runs. Bids of builders are validated and passed
on, but a proposal always carries the payload of the node's own execution
client.

The seeds of the PQ keys of a validator come from a mnemonic (ERC-8517), and a
validator is handed to a node as an ERC-8519 keystore (version 5), which holds
its account seed. The beacon node and the validator client load such keystores
from `--validators-dir`: a directory named `0x<leanXMSS public key>` that holds
the keystore as `keystore.json`, and its password in the file of the same name
in `--secrets-dir`.

The keystore names its chain ID, role, leanXMSS public key and VRF root, and
for a key over a part of the leaves or slots, the `xmss_log_lifetime` and
`vrf_log_lifetime`; the checksum covers them all. Its keys need neither the
cache files of the network nor `--pq-xmss-leaves` and `--pq-vrf-slots`. A
keystore is refused when:

- its role is not that of a validator, or its chain ID is not the
  `DEPOSIT_CHAIN_ID` of the network;
- its keys do not cover the full ranges, unless the node runs with
  `--allow-devnet-pruning`, which the keys of a devnet need;
- its public key or VRF root is not that of its seed;
- its keys cover 2**24 leaves or slots or more and there is no usable cache:
  the node does not hash trees of that size.

The caches of its trees are beside the keystore as `keystore.xmsscache` and
`keystore.vrfcache`. One that is missing, or does not match the key, is hashed
anew.

A validator of such a keystore has no BLS key. Where a validator is named by
one (log lines, the keymanager API, the slashing protection database), it has
a local name derived from its account seed, which signs nothing on a PQ
network; the `Local validator attached` line gives it next to the leanXMSS
public key. The keymanager API lists and removes these validators, it does
not import ERC-8519 keystores. A leanXMSS key must never sign at one leaf
twice: each message is signed at the next leaf of the key's range, and the
counter of the leaves used is written to the `pq_xmss_leaf_counters`
database of the validators directory before the signature is made. Do not
load a keystore in two nodes, and keep that database when a keystore moves.
A key that the database has no counter for starts one leaf further for each
slot since genesis, over at most half of its range, as it may have signed
elsewhere; the node warns about it. It always skips at least the first leaf,
which the proof of possession of a registered key is signed at. None of this
helps when an old copy of the database is restored: do not restore one.
A key whose range is used up signs no more, which for the 65536 leaves of a
devnet key is after about as many messages: an attestation each slot, and
the few others of its duties. The `pq_xmss_leaves` database of earlier
versions is no longer read.

Validators with BLS keystores still work. `--pq-seed-mnemonic-file` names a
file with the mnemonic of their keys: the validator whose BLS key is at index
`i` of the mnemonic (ERC-2334) uses the account
`m/5326/3600/<chain ID>/0/<i>/0`, on the chain ID that is the
`DEPOSIT_CHAIN_ID` of the network. The node finds `i` by deriving the BLS
keys of the mnemonic from `--pq-seed-account-min` (0 by default) up to
`--pq-seed-account-max`, which takes a few milliseconds per account: give the
range of the keys of the node. The validator client takes the same options.
Without the mnemonic, the PQ keys of these validators derive from their BLS
keys as on pq-devnet-0 and pq-devnet-1.

## Measurement events

`--telemetry-events=cl,orbit` makes the beacon node export the measurement
events of the [event contract](https://github.com/ethDreamer/pq-measurement-spec)
`eth.telemetry/0.6` as OTLP log records. The selectors, separated by commas
and each given once, are:

- `cl`: the `cl` family (blocks and payload envelopes published, received,
  validated and imported);
- `orbit`: the `orbit` family (the proposal duties of attached validators,
  the packing of attestation signatures into their blocks, and the
  verification of the attestation signatures of the blocks imported);
- `cl-attestation`: single attestations published and received over gossip,
  and the attestation subnets subscribed to.
  `--telemetry-attestation-slots=4,8,16,24` limits the attestations recorded
  to those of the given positions in the epoch; by default all slots are
  recorded. The option is refused without the selector.

The `pq` family, of aggregates and their proofs, went with the aggregation of
attestations; it and the `bandwidth` family are refused, as is any other
name. Without `--telemetry-events` nothing is recorded or exported.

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

What is not recorded: the `origin_dispatch` of a publication, which is
`not_exposed` (the gossip library has no hook where the queue of a peer takes
a message), receipts of blocks and envelopes that come over request/response
or the REST API, and anything in the validator client, which does not take
the option.

The pinned ethereum-package does not load in the Kurtosis 2.1.0 packaged at
apt.fury.io/kurtosis-tech: it calls `plan.get_cluster_type()`, `GpuConfig` and
`store_service_files` with `depends_on`, which that release lacks. Run
`launch.sh` with the CLI of github.com/kurtosis-tech/kurtosis-cli-release-artifacts
(1.23.0 or later), after `kurtosis engine restart` with that CLI.

`launch.sh` downloads only the images that are missing, so pull the
`orb-devnet-0` images of the other clients again before a run: the package
passes flags that older builds refuse.
