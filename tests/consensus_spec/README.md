Tests based on scenarios generated from the [consensus spec](https://github.com/ethereum/consensus-spec-tests/).

## PQ feature fork

The tests of the PQ feature fork are not in a release of the consensus spec
tests: they are made from the consensus specs at the commit the PQ code
follows, `66f143ec87da07452e3059b0954584014043125e`, which takes
[uv](https://docs.astral.sh/uv/) and about ten minutes:

```sh
git clone https://github.com/ethereum/consensus-specs && cd consensus-specs
git checkout 66f143ec87da07452e3059b0954584014043125e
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
Of `operations`, the `parent_execution_payload` case
`parent_payload_deposit_before_preregistration` is left out: the client
processes preregistrations before deposits, as in consensus-specs#5942, which
these vectors predate.

Not run: `fork` (the state before the fork is one of EIP-8483, which is not
implemented), `fast_confirmation` (run for no fork yet) and the partial data
column sidecar cases of `networking` (no runner for any fork).

Proofs in these tests are the stand-in of the Python spec, the concatenation
of the signatures they prove, which the `Reference` backend of
`beacon_chain/spec/pq_stark` verifies; it is the default of a process that does
not load the leanVM prover.
