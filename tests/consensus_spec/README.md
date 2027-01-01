Tests based on scenarios generated from the [consensus spec](https://github.com/ethereum/consensus-spec-tests/).

## Izar

- `izar/all_izar_fixtures` runs `ssz_static`, `operations`, `sanity`,
  `finality`, `random`, `epoch_processing`, `rewards`, `fork` and
  `transition`;
- the gossip validation and fork choice runners of all forks run
  `networking` and `fork_choice`.

Of `ssz_static`, the cases of the lists that the spec names as types of
their own (`Attestations`, `Withdrawals`, ...) are left out: here they are the
types of fields, with their limits. The `ssz_limit` cases over a limit
(`valid: false`, no `roots.yaml`) are not run: the SSZ decoding does not check
the limits of lists, which the state transition checks.

Not run: `fast_confirmation` (run for no fork yet) and the partial data
column sidecar cases of `networking` (no runner for any fork).
