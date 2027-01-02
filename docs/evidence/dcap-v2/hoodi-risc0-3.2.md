# Hoodi DCAP V2 — RISC Zero 3.2 acceptance log

Sanitized historical record for Ethereum Hoodi (560048) only. The administrative
transactions below were mined. Proof and raw quote checks were **read-only RPC
simulations**, not transactions. No clock changes, state overrides or collateral
writes were used for live acceptance.

- [V2 entrypoint](https://hoodi.etherscan.io/address/0x873aedb487bf32353d4b2a198fe77bd0b31aa9f2)
  → [RISC Zero router](https://hoodi.etherscan.io/address/0x32Db7dc407AC886807277636a1633A1381748DD8)
  → unpaused emergency stop → 3.2.0 verifier.
- [Deployment manifest](../../../rust-crates/libraries/network-registry/deployment/v2.0/560048/manifest.json):
  use the last `risc0Rotations` entry for active RISC Zero programs, not the original 3.1 plan.
- Both modes were built twice from `0169afe36db6e869e3244f1787023abbf3d71b57`.
  The two builds within each mode matched in bytes and native image ID.
  The strict and minimal IDs differ. Strict is the default.
- Finalized readback: [4328570](https://hoodi.etherscan.io/block/4328570),
  `0x68a55139e411d35a8dfc4d5059c3260c6be70ea076f9e96a54f9ad1e235f8fb1`.
  Selector `0xe71e6620` permanently frozen; `0x2f34b762` active. Both old IDs
  removed. All six SP1 IDs, modes, default and verifier configuration preserved.
  V2 ZK unpaused, fee 0 bp.

## Deployment and recovery

Before the entrypoint replacement, the existing PCCS Router switched PCKHelperV2
from `0x49ff089cf2f7007de085f208acd4d1edbbad06ca` to
`0x7923e1819fd9eede9e677532ee26487c88863318` at
[nonce 275, block 3917978](https://hoodi.etherscan.io/tx/0xd71c85094eade9bd1e917a1edfdb1973d648a47d5c660f21b0ebc82842cec430).
The replacement reused the live helper and synchronized the V2 registry.
The RISC Zero rotation did not update PCCS.

| Nonce | Block | Transaction | Gas used |
|---:|---:|---|---:|
| 299 | 4328461 | [Freeze 3.1](https://hoodi.etherscan.io/tx/0x4303b15348912f6c44319fb27999e0b8ec8e5f32cfe35ed89d275d55177496cf) | 32,392 |
| 300 | 4328462 | [Register strict — reverted, out of gas](https://hoodi.etherscan.io/tx/0x9b7ac45644645eb751116108f53c3b7eef63bf025b5cfd4df08ff0752345531f) | 136,666 |
| 301 | 4328525 | [Retry strict registration](https://hoodi.etherscan.io/tx/0x3736b8ee37ac0ea70893ec23c12d2c783f2b7cec0f3fc47d93c9d37ba03e3fde) | 364,204 |
| 302 | 4328536 | [Register minimal](https://hoodi.etherscan.io/tx/0x6aa4a862f7a6d6e47ee58c3306e6f2811024e0889770746f633e7d0a5d245dcc) | 364,216 |
| 303 | 4328537 | [Set strict default](https://hoodi.etherscan.io/tx/0x6e8deefe5e971d0b6b519398f3a476f65fee83051b3029a7da870fa2fdccb857) | 39,584 |
| 304 | 4328538 | [Remove old strict](https://hoodi.etherscan.io/tx/0x10242344d77a076f97cf0fd7c2e36cbb59907d1a7c05b5c7d265b833ea38e12c) | 68,163 |
| 305 | 4328540 | [Remove old minimal](https://hoodi.etherscan.io/tx/0x32079fc0f3b74551161f7f92e24fe7048a59adff3bf2207c8342f0ef01249be1) | 68,163 |
| 306 | 4328542 | [Enable 3.2](https://hoodi.etherscan.io/tx/0x5dfcfcc0d152a9f157a903506ebb796b886257989321858f6ce4646a37ad7dbb) | 134,518 |

Nonce 300 consumed its entire gas limit. After reconciling receipts, the
coordinator simulated the remaining calls in order and re-estimated gas before
signing each one. The freeze was not replayed. RISC Zero failed closed for
**18m 36s** between the freeze and activation (block timestamps 1798768596 and
1798769712); there was no global pause or fallback to 3.1.
Seven successes used 1,071,240 gas (0.001212003072782274 Hoodi ETH);
including the failed attempt: 1,207,906 gas (0.001356664064258792 Hoodi ETH).

The recovery checkpoint recorded `c5e5c6ff6b75bfd1fbe870038a0014a9666452d6`
before re-signing. Its signed equivalent in Git history is
`de6d0d56311056eb3d65e23fcc90c7f24c7e2b11`. Both have tree
`a50c601cff61d11c2f383bc79e6585ebbc260225`. The failed receipt and coordinator
metadata were added retrospectively; the source pin, seven successful transaction
hashes, readback block and pre-rotation manifest digest are unchanged.

## Proof acceptance

The six fresh Groth16 proofs used [authenticated inputs](../../../scripts/fork-dcap-v2/hoodi-4323419.sha256)
from block 4323419. Both modes passed independent Rust verification.
Each cell below is a successful V2 call and its **simulated gas**, not a fee
paid. Each call was simulated separately with `eth_simulateV1` on top of
[block 4328551](https://hoodi.etherscan.io/block/4328551).

| Quote | Strict default | Strict explicit | Minimal explicit | Journal bytes |
|---|---:|---:|---:|---:|
| SGX V3 | 681,097 | 680,055 | 680,043 | 477 |
| TDX V4 | 671,738 | 670,696 | 670,708 | 317 |
| Google TDX V5 | 671,737 | 670,695 | 670,707 | 317 |

- All nine simulated events matched backend, format 2.1, mode, program ID and journal.
- At 4328551, all 24 negative controls rejected a mode mismatch, a removed ID,
  an unknown selector or a frozen selector.
- At finalized block 4328570, read-only calls passed again: 6/6 router checks,
  9/9 V2 ZK calls and 9/9 raw calls. Every ZK output matched its journal byte for
  byte. Raw and ZK outputs matched except for the expected verification timestamp.
  Raw body and full quote hashes were checked against the original bytes.

SHA-256 of the decoded payload bytes, not of the JSON or hex strings. Each
260-byte seal includes its selector. Journals match across modes for these
fixtures. These digests identify the tested artifacts; they do not prove
acceptance on their own or change the output's Keccak-256 commitments.

| Fixture | Strict seal | Minimal seal | Journal |
|---|---|---|---|
| ata-sgx-v3 | `d3b8dde80544e8a01491eaa89e32164a5e010184230c764c30674ad5d674e835` | `ea2806b087b8dd8925e202376c34898cc3b561415f07a8693180a31cf16c4084` | `3bab16cfeded91fc0ca65702064dff58f5894f9461c865935d281bd665adb8f7` |
| ata-tdx-v4 | `94cbe3aa9bdfa2380837da42f16fce76b4f76836409aae949ad293cfeb4ddde7` | `2e6980fb6e7ee5e25c6f6c551ebd0fedab2574243dd93660ebe455a840fd97ec` | `36d753e13eb8b402e54dd7e7bb18737c42ef0ad18acfe961acf68872a6d40d3b` |
| v5 | `d9977a812c2e35ce959895028054f86b1bf86a5dcc08888e325dec37846bbdf6` | `1d480dc09cdb816e475fdce56f1c9861e91bb4ac3a2d14d2b7ff22d1d4781d87` | `eea23594da9cbe391fea34bd2b41f34fa22f2ecbb0aaf130b3182dbd09bc2673` |

See the [reproduction and fork instructions](../../dcap-v2-risc0-3.2-upgrade.md).
The historical fork rehearses the rotation **before** replaying the proofs;
the post-rotation live checks above required no simulated configuration changes.
Results are specific to these snapshots, not a guarantee of future collateral validity.
