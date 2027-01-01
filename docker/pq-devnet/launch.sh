#!/usr/bin/env bash
# Launch the orb-devnet-0 interop network in Kurtosis: the pinned pq-orb
# ethereum-package with network.yaml. Requires Git, Kurtosis, Docker and the
# `nimbus-eth2/orb-devnet-0` image from build-image.sh. Extra arguments go to
# `kurtosis run`.
#
# The package uses `plan.get_cluster_type()`, `GpuConfig` and the
# `depends_on` of `store_service_files`, which the Kurtosis 2.1.0 packaged at
# apt.fury.io/kurtosis-tech does not have: run it with the CLI of
# github.com/kurtosis-tech/kurtosis-cli-release-artifacts (1.23.0 or later)
# and its engine (`kurtosis engine restart` with that CLI).
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
package_revision=c1cf02026a6f4b97e3fbb17096e2b699cf307526
run_dir=$(mktemp -d "${TMPDIR:-/tmp}/nimbus-pq-kurtosis.XXXXXX")
run_dir=$(cd -- "$run_dir" && pwd -P)
package_dir="$run_dir/ethereum-package"

git init --quiet "$package_dir"
git -C "$package_dir" remote add origin \
  https://github.com/ethpandaops/ethereum-package.git
git -C "$package_dir" fetch --quiet --depth 1 origin "$package_revision"
git -C "$package_dir" checkout --quiet --detach "$package_revision"

exec kurtosis run \
  --enclave "${PQ_ENCLAVE:-nimbus-orb}" \
  --image-download missing \
  --args-file "$here/network.yaml" \
  "$@" "$package_dir"
