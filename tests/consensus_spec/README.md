Tests based on scenarios generated from the [consensus spec](https://github.com/ethereum/consensus-spec-tests/).

## PQ feature fork

The tests of the PQ feature fork are not in a release of the consensus spec
tests: they are made from the consensus specs at the commit the PQ code
follows, `eda0e51e7ff0411b57e2947a285225c4f5ad059a`, which takes
[uv](https://docs.astral.sh/uv/) and about ten minutes:

```sh
git clone https://github.com/ethereum/consensus-specs && cd consensus-specs
git checkout eda0e51e7ff0411b57e2947a285225c4f5ad059a
make test reftests=true fork=pq preset=minimal
```

This writes `reftests/minimal/pq`. Copy that directory to
`vendor/nim-eth2-scenarios/tests-<spec version>/minimal/pq`, next to the tests
of the other forks (a symbolic link is not followed), and build and run
`consensus_spec_tests_minimal`:

- `pq/all_pq_fixtures` runs `ssz_static`, `operations`, `sanity`, `finality`,
  `random`, `epoch_processing` and `rewards`;
- the gossip validation and fork choice runners of all forks run
  `networking` and `fork_choice`.

Without that directory these suites are left out and nothing else changes.
Of `ssz_static`, the cases of the lists that the spec names as types of
their own (`Attestations`, `Withdrawals`, ...) are left out: here they are the
types of fields, with their limits. The `ssz_limit` cases over a limit
(`valid: false`, no `roots.yaml`) are not run: the SSZ decoding does not check
the limits of lists, which the state transition checks.

Not run: `fork` (the state before the fork is one of EIP-8483, which is not
implemented), `fast_confirmation` (run for no fork yet) and the partial data
column sidecar cases of `networking` (no runner for any fork).
