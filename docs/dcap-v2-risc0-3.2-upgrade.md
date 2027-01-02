# RISC Zero 3.2 — Hoodi V2

**Completed on Hoodi only.** See the [sanitized proof acceptance and recovery log](evidence/dcap-v2/hoodi-risc0-3.2.md).
The operator steps below describe the historical one-time rotation. Do not
repeat it on the already upgraded deployment or use it for another network.

Rebuild from signed inputs. Do **not** accept or compress old receipts, reuse old
checkpoints, or carry forward attestations verified only by an affected circuit.
See [zkVM advisory](https://github.com/risc0/risc0/security/advisories/GHSA-2hwm-f3w3-mqh4)
and [Ethereum advisory](https://github.com/risc0/risc0-ethereum/security/advisories/GHSA-q269-jqj2-29mg).

* SDK, Ethereum contracts, r0vm and cargo-risczero 3.2.0; risc0-build 3.0.8,
  risc0-groth16 3.0.7, RV32IM/recursion/Keccak circuits 4.2.0. See the three Cargo locks.
* Ethereum submodule [v3.2.0](https://github.com/risc0/risc0-ethereum/tree/bc57ee1bb953b5ac15518bd0b9dc251290d7c584).
  The SDK derives the Groth16 selector from verifier parameters. On Hoodi the
  existing V2 entrypoint requires explicit routes; do not change the default router.
* No V1.1, SP1, PCCS, journal 2.1 or production contract code change. V2 set
  aggregation and dev proofs remain prohibited. Other networks without V2 use
  the normal full deployment, never this rotation.

## Proof inputs

The three public quotes are the existing SGX V3, TDX V4 and Google V5 fixtures,
with signed collateral refreshed against Hoodi **4323419** (timestamp 1798703628,
hash `0xd56456d21fe18e675d8c95abba1761b985d49e272b04c987de759b67372590db`).
The RPC's raw default result and strict/minimal native journals must match
byte-for-byte. This is a fixed fork regression, not a guarantee about future
live PCCS state. Use the reviewed input bundle; do not regenerate from the
old September JSON journals. The separate Alibaba V5 policy test is offline.

To reproduce the inputs while the same signed data remains available:

```bash
export DCAP_RPC_URL='<Hoodi read RPC>'
cargo +1.97.0 run --locked --manifest-path rust-crates/Cargo.toml \
  -p automata-dcap-zkvm --example hoodi_v2_inputs -- \
  4323419 evm/forge-test/assets/v2/fixtures /absolute/new/inputs
(cd /absolute/new/inputs && shasum -a 256 -c /absolute/repo/scripts/fork-dcap-v2/hoodi-4323419.sha256)
```

The PCCS reader fetches current signed collateral; if it rotates, the comparison
against the pinned block can fail. Use the original bundle for the fork. For
live acceptance acquire a fresh finalized block, review new inputs/checksums
and regenerate proofs instead of editing a journal, changing timestamps or
writing to shared DAOs.

## Mac execution (no keys or transactions)

Use the exact **committed** patch on Apple Silicon, Docker Desktop with Rosetta
and Apple Virtualization enabled, 16 GiB assigned to Docker. Keep sufficient
free space for four clean builds, all receipts and the Cargo workspace.
Install Python 3, rustup, rzup and Docker Desktop if not already present.
From the repository root:

```bash
git submodule update --init --recursive
git -C evm/lib/risc0-ethereum rev-parse HEAD
rustup toolchain install 1.88.0 --profile minimal
rustup toolchain install 1.97.0 --profile minimal
rzup install cargo-risczero 3.2.0
rzup install r0vm 3.2.0
cargo risczero --version
r0vm --version
rustc +risc0 --version
docker run --rm --platform linux/amd64 --entrypoint /bin/true \
  risczero/risc0-guest-builder:r0.1.88.0@sha256:3e12f71bacd27527a61dea96fa0e53e468c99aa261d3a1019b593f6dbd943eb3
docker pull --platform linux/amd64 \
  risczero/risc0-groth16-prover@sha256:0f142e7dbc254c79698d7d23c15e4eee77214c173c082aabda451385016cde21
```

Require CLI and r0vm **3.2.0**, RISC Zero rustc **1.88.0**. Keep the existing
RISC Zero compiler. The final image is the AMD64 manifest of v2026-12-01.1.
Download the reviewed archive into Downloads; verify its digest before extraction:

```bash
set -o pipefail
DCAP_WORK=$(mktemp -d "$PWD/../hoodi-r32.XXXXXX")
DCAP_PACK="$HOME/Downloads/hoodi-4323419-inputs.tar.gz"
echo "02528c831a97cb321985b2abc1673e60ab7537ca9467edd53f485c15e92ab5d7  $DCAP_PACK" | shasum -a 256 -c -
mkdir "$DCAP_WORK/inputs"
tar -xzf "$DCAP_PACK" -C "$DCAP_WORK/inputs"
export DCAP_PROOF_MEMORY=12g
caffeinate -i bash scripts/fork-dcap-v2/risc0-v32-on-mac.sh \
  "$(git rev-parse HEAD)" "$DCAP_WORK/result" "$DCAP_WORK/inputs" \
  2>&1 | tee "$DCAP_WORK/session.log"
```

The runner checks all three input digests before Docker builds. It compares
two clean builds per mode and uses the verified archive's ELF and native image ID.
It stops before proving if a mode is mislabeled or an ID is missing, malformed,
zero or identical to the other mode's ID. It executes negative controls,
then serially proves, compresses, wraps and verifies six Groth16 receipts.
Guest panics followed by `native_and_guest=PASS` are expected negative controls.
CPU proving can be quiet for a long time. Return `result/return.tar.gz` privately
even on failure, and keep the local workspace. Do not commit logs or archives.

## Verify the return, then rehearse on a fork

Check the return archive's member paths and checksums, source commit, exit status,
both evidence archives (via `methods/docker/verify-returned.py`), and the two
program IDs recomputed from the actual programs. Check the input hashes against
`scripts/fork-dcap-v2/hoodi-4323419.sha256`. Do not derive IDs from file SHA-256.
Only stage the six `{strict,minimal}/{ata-sgx-v3,ata-tdx-v4,v5}/verified/evm-proof.json`
files under the ignored proof directory below. Use an archive RPC for this block:

```bash
export FOUNDRY_PROFILE=fork_osaka DCAP_FORK_BLOCK=4323419
export DCAP_FORK_RPC='<Hoodi archive RPC>'
export DCAP_RISC0_PROOF_DIR=forge-test/assets/v2/local-fork/risc0-v32
export DCAP_RISC0_STRICT_ID='<verified 0x-prefixed strict image ID>'
export DCAP_RISC0_MINIMAL_ID='<verified 0x-prefixed minimal image ID>'
forge test --root evm --match-contract 'RiscZeroV32.*Test' -vv
```

The fork uses the deployed entrypoint and upstream emergency-stop router, not
new verifiers, mocked calls, a changed clock or collateral upserts. The returned-proof
test must **pass, not skip**. It compares each journal with raw verification and
tests strict default, explicit mode, wrong mode, wrong ID, changed seal and journal.
Upstream test receipts and synthetic ID migration tests alone are not DCAP proof acceptance.

## Operator only: Hoodi in-place rotation

After admission of the new builds and proofs, use a clean committed checkout.
Copy [the configuration](../scripts/deploy-dcap-v2/rotate-risc0.example.json)
outside the repository. Confirm the owner, set its Foundry keystore alias, and
fill each program's `id`, `buildSourceCommit` (`source-commit.txt`),
`artifactSha256` (`programs/MODE.elf`) and `evidenceSha256` (`MODE-evidence.tar.gz`).
Hashes are lowercase hex without a prefix; IDs use 0x. No Etherscan key or new
contract deployment is needed. Reserve the signer exclusively during rotation.

```bash
export DCAP_RPC_URL='<Hoodi RPC with logs and finalized state>'
export DCAP_CONFIG=/absolute/path/rotation.json
export DCAP_RUN=/absolute/new/private-run-directory
node scripts/deploy-dcap-v2/deploy.mjs "$DCAP_CONFIG" "$DCAP_RUN"
```

This command only simulates. Review the configuration digest in `state.json`, finalized snapshot and isolated
`broadcast/RotateRiscZeroV2.s.sol/560048/dry-run/rotate-latest.json`.
Keep the same configuration for broadcast. Use an RPC that supports ordered
`eth_simulateV1` calls and per-transaction `eth_estimateGas`; do not reuse Forge
gas limits. The coordinator uses the higher estimate plus a 30% buffer, with
a per-call budget of 1,000,000 gas.
The script permanently freezes `0xe71e6620`, adds only changed IDs, selects
the new strict default before removing superseded IDs, then adds `0x2f34b762`
to the same official router. No global pause, SP1 changes or PCCS writes.
Never restore the previous circuit as rollback.

Only the operator may append `--broadcast` to that command after approval.
On `WAIT_FINALIZATION`, repeat with `--broadcast` and the same directory, not
`--resume`. For an interrupted send inspect receipts, nonces and the isolated
Foundry files first; use `--broadcast --resume` only for a confirmed incomplete
matching sequence. A mined revert consumes its nonce, not the action. The script
reconciles all attempted hashes with canonical transactions and receipts before
resuming. Never discard checkpoints or restart blindly.
After finalized readback, only `deployment/v2.0/560048/manifest.json` receives
an appended `risc0Rotations` record. Its last record supersedes the original
`plan.programs` for RISC Zero. The record distinguishes `sourceCommit` from the
publication tooling's `coordinatorCommit` and separates successful `transactions`
from finalized `failedAttempts`. Nonce, status, block and gas quantities use RPC hex.
Addresses, original deployment transactions, SP1
provenance, `current`, V1.1 and the PCCS repository are unchanged.
