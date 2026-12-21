Tests based on scenarios generated from the [consensus spec](https://github.com/ethereum/consensus-spec-tests/).

## PQ feature fork

The tests of the PQ feature fork are not in a release of the consensus spec
tests: they are made from the consensus specs at the commit the PQ code
follows, `9954c20cef5b2e7978788f819f6b6e1db1d53a33`, which takes
[uv](https://docs.astral.sh/uv/) 0.13.4 or later and about twenty minutes:

```sh
git clone https://github.com/ethereum/consensus-specs && cd consensus-specs
git checkout 9954c20cef5b2e7978788f819f6b6e1db1d53a33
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

Not run: `fork` (the state before the fork is an Izar state: Nimbus has no
Izar state, and upgrades a Heze state to Izar and PQ at once, at the same
epoch), `fast_confirmation` (run for no fork yet) and the partial data
column sidecar cases of `networking` (no runner for any fork).
