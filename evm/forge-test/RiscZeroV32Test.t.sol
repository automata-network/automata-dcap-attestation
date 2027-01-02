// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {RiscZeroGroth16Verifier} from "risc0/groth16/RiscZeroGroth16Verifier.sol";
import {ControlID} from "risc0/groth16/ControlID.sol";
import {IRiscZeroVerifier} from "risc0/IRiscZeroVerifier.sol";
import {AutomataDcapAttestationV2} from "../contracts/AutomataDcapAttestationV2.sol";
import {ZkCoProcessorType} from "../contracts/AttestationEntrypointBase.sol";
import {TestReceipt as CurrentReceipt} from "../lib/risc0-ethereum/contracts/test/TestReceiptV3_2.sol";
import {TestReceipt as OldReceipt} from "../lib/risc0-ethereum/contracts/test/TestReceiptV3_1.sol";
import {TestReceipt as LegacyReceipt} from "../lib/risc0-ethereum/contracts/test/TestReceiptV3_0.sol";
import {RotateRiscZeroV2} from "../forge-script/RotateRiscZeroV2.s.sol";

/// Upstream cryptographic controls, not DCAP guest acceptance evidence.
contract RiscZeroV32Test is Test {
    IRiscZeroVerifier internal verifier;

    function setUp() public virtual {
        RiscZeroGroth16Verifier fresh = new RiscZeroGroth16Verifier(ControlID.CONTROL_ROOT, ControlID.BN254_CONTROL_ID);
        assertEq(fresh.SELECTOR(), bytes4(0x2f34b762));
        verifier = fresh;
    }

    function testRepairedCircuitAcceptsRealUpstreamReceipt() public view {
        verifier.verify(CurrentReceipt.SEAL, CurrentReceipt.IMAGE_ID, sha256(CurrentReceipt.JOURNAL));
    }

    function testOldReceiptRejectedEvenIfSelectorIsRelabeled() public view {
        _reject(LegacyReceipt.SEAL, LegacyReceipt.IMAGE_ID, sha256(LegacyReceipt.JOURNAL));
        _reject(OldReceipt.SEAL, OldReceipt.IMAGE_ID, sha256(OldReceipt.JOURNAL));
        bytes memory changed = OldReceipt.SEAL;
        bytes4 selector = 0x2f34b762;
        for (uint256 i; i < 4; ++i) {
            changed[i] = selector[i];
        }
        _reject(changed, OldReceipt.IMAGE_ID, sha256(OldReceipt.JOURNAL));
    }

    function testWrongImageJournalAndSealRejected() public view {
        _reject(CurrentReceipt.SEAL, bytes32(uint256(CurrentReceipt.IMAGE_ID) ^ 1), sha256(CurrentReceipt.JOURNAL));
        _reject(CurrentReceipt.SEAL, CurrentReceipt.IMAGE_ID, sha256(bytes.concat(CurrentReceipt.JOURNAL, hex"01")));
        bytes memory changed = CurrentReceipt.SEAL;
        changed[changed.length - 1] ^= 0x01;
        _reject(changed, CurrentReceipt.IMAGE_ID, sha256(CurrentReceipt.JOURNAL));
    }

    function _reject(bytes memory seal, bytes32 id, bytes32 journalDigest) internal view {
        // Invalid curve points can consume all forwarded precompile gas.
        (bool ok,) = address(verifier).staticcall{gas: 5_000_000}(
            abi.encodeCall(IRiscZeroVerifier.verify, (seal, id, journalDigest))
        );
        assertFalse(ok, "invalid receipt accepted");
    }
}

contract RiscZeroV32HoodiForkTest is RiscZeroV32Test {
    ZkCoProcessorType constant R0 = ZkCoProcessorType.RiscZero;
    ZkCoProcessorType constant SP1 = ZkCoProcessorType.Succinct;
    AutomataDcapAttestationV2 entry;

    function setUp() public override {
        string memory rpc = vm.envOr("DCAP_FORK_RPC", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true, "Hoodi RPC required; not fork acceptance");
            return;
        }
        vm.createSelectFork(rpc, vm.envUint("DCAP_FORK_BLOCK"));
        // Run with FOUNDRY_PROFILE=fork_osaka; the deployed router uses modern opcodes.
        assertEq(block.chainid, 560048, "Hoodi only");
        entry = AutomataDcapAttestationV2(
            vm.parseJsonAddress(
                vm.readFile("../rust-crates/libraries/network-registry/deployment/v2.0/560048/dcap.json"),
                ".AutomataDcapAttestationV2"
            )
        );
        // Official router, including its emergency-stop wrapper; no mocks or etching.
        verifier = IRiscZeroVerifier(0x32Db7dc407AC886807277636a1633A1381748DD8);
        RiscZeroGroth16Verifier direct = RiscZeroGroth16Verifier(0x1C41Bfb0C782a517B68ac7aD6e737aFE3f85d7d3);
        assertEq(direct.SELECTOR(), bytes4(0x2f34b762));
        assertEq(direct.VERSION(), "3.2.0");
    }

    /// Cryptographic verification against the deployed route, separate from
    /// historical collateral acceptance in DcapV2ForkTest.
    function testReturnedDcapProofsAndNegatives() public {
        string memory directory = vm.envOr("DCAP_RISC0_PROOF_DIR", string(""));
        if (bytes(directory).length == 0) {
            vm.skip(true, "returned DCAP proofs required");
            return;
        }
        bytes32 strictId = vm.envBytes32("DCAP_RISC0_STRICT_ID");
        bytes32 minimalId = vm.envBytes32("DCAP_RISC0_MINIMAL_ID");
        assertTrue(strictId != bytes32(0) && minimalId != bytes32(0) && strictId != minimalId);
        _rotate([strictId, minimalId]);
        string[3] memory fixtures = [string("ata-sgx-v3"), string("ata-tdx-v4"), string("v5")];
        for (uint256 mode; mode < 2; ++mode) {
            for (uint256 i; i < fixtures.length; ++i) {
                string memory payload = vm.readFile(
                    string.concat(
                        directory, mode == 0 ? "/strict/" : "/minimal/", fixtures[i], "/verified/evm-proof.json"
                    )
                );
                bytes32 id = vm.parseJsonBytes32(payload, ".programId");
                assertEq(id, mode == 0 ? strictId : minimalId);
                assertEq(vm.parseJsonBool(payload, ".minCheck"), mode == 1);
                assertEq(vm.parseJsonUint(payload, ".backend"), 1);
                bytes memory seal = vm.parseJsonBytes(payload, ".proof");
                bytes memory journal = vm.parseJsonBytes(payload, ".journal");
                string memory fixture =
                    vm.readFile(string.concat("forge-test/assets/v2/fixtures/", fixtures[i], ".json"));
                (bool rawOk, bytes memory expected,) =
                    entry.verifyAndAttestOnChainV2(vm.parseJsonBytes(fixture, ".quote"), 0, mode == 1);
                assertTrue(rawOk);
                assertEq(journal, expected);
                assertEq(seal.length, 260);
                assertEq(bytes4(seal), bytes4(0x2f34b762));
                verifier.verify{gas: 5_000_000}(seal, id, sha256(journal));
                (bool success, bytes memory result) =
                    entry.verifyAndAttestWithZKProofV2(journal, R0, seal, id, 0, mode == 1);
                assertTrue(success);
                assertEq(result, expected);
                if (mode == 0) {
                    (success, result) = entry.verifyAndAttestWithZKProofV2(journal, R0, seal);
                    assertTrue(success);
                    assertEq(result, expected);
                }
                (success,) = entry.verifyAndAttestWithZKProofV2(journal, R0, seal, id, 0, mode != 1);
                assertFalse(success);
                _reject(seal, mode == 0 ? minimalId : strictId, sha256(journal));
                _reject(seal, id, sha256(bytes.concat(journal, hex"01")));
                seal[seal.length - 1] ^= 0x01;
                _reject(seal, id, sha256(journal));
            }
        }
    }

    function _ids() internal view returns (bytes32[2] memory old) {
        old[0] = entry.programIdentifierV2(R0);
        bytes32[] memory ids = entry.programIdentifiersV2(R0);
        assertEq(ids.length, 2);
        old[1] = ids[0] == old[0] ? ids[1] : ids[0];
    }

    function _sp1() internal view returns (bytes32 digest) {
        bytes32[] memory ids = entry.programIdentifiersV2(SP1);
        assertGt(ids.length, 0);
        digest = keccak256(
            abi.encode(
                ids,
                entry.programIdentifierV2(SP1),
                entry.zkVerifierV2(SP1),
                entry.zkVerifierV2(SP1, 0x4388a21c),
                entry.zkV2Paused(),
                entry.getBp()
            )
        );
        for (uint256 i; i < ids.length; ++i) {
            (bool registered, bool minimal) = entry.programModeV2(SP1, ids[i]);
            digest = keccak256(abi.encode(digest, registered, minimal));
        }
    }

    function _rotate(bytes32[2] memory next) internal {
        bytes32 preserved = _sp1();
        bytes32[2] memory old = _ids();
        new RotateRiscZeroV2().rotate(entry, entry.owner(), address(verifier), old, next);
        assertEq(entry.zkVerifierV2(R0, 0x2f34b762), address(verifier));
        assertEq(entry.zkVerifierV2(R0, 0x73c457ba), address(0));
        assertEq(entry.zkVerifierV2(R0, 0xffffffff), address(0));
        assertEq(_sp1(), preserved);
        bytes memory frozen = abi.encodeWithSignature("ZK_Route_Frozen(uint8,bytes4)", uint8(1), bytes4(0xe71e6620));
        for (uint256 i; i < 2; ++i) {
            vm.expectRevert(frozen);
            entry.verifyAndAttestWithZKProofV2(OldReceipt.JOURNAL, R0, OldReceipt.SEAL, next[i], 0, i == 1);
            if (next[i] != old[i]) {
                (bool registered,) = entry.programModeV2(R0, old[i]);
                assertFalse(registered);
            }
        }
        vm.prank(entry.owner());
        vm.expectRevert(frozen);
        entry.addVerifyRoute(R0, 0xe71e6620, address(verifier));
    }

    function testRotateUnchangedIds() public {
        _rotate(_ids());
    }

    // Synthetic IDs only exercise administration. Never use them for proof acceptance.
    function testRotateBothIds() public {
        _rotate([keccak256("test strict"), keccak256("test minimal")]);
    }

    function testRotateOnlyStrict() public {
        _rotate([keccak256("test strict"), _ids()[1]]);
    }

    function testRotateOnlyMinimal() public {
        _rotate([_ids()[0], keccak256("test minimal")]);
    }

    function testRotateRefusesSwappedModes() public {
        bytes32[2] memory old = _ids();
        RotateRiscZeroV2 script = new RotateRiscZeroV2();
        address owner = entry.owner();
        vm.expectRevert("Mode change");
        script.rotate(entry, owner, address(verifier), old, [old[1], old[0]]);
        assertEq(entry.zkVerifierV2(R0, 0xe71e6620), address(verifier));
    }

    function testRawUnaffectedByRotation() public {
        _rotate(_ids());
        string[3] memory names = [string("ata-sgx-v3"), string("ata-tdx-v4"), string("v5")];
        for (uint256 i; i < 3; ++i) {
            string memory fixture = vm.readFile(string.concat("forge-test/assets/v2/fixtures/", names[i], ".json"));
            bytes memory quote = vm.parseJsonBytes(fixture, ".quote");
            (bool ok, bytes memory journal, bytes memory body) = entry.verifyAndAttestOnChainV2(quote);
            assertTrue(ok);
            for (uint256 mode; mode < 2; ++mode) {
                (bool accepted, bytes memory explicitJournal, bytes memory explicitBody) =
                    entry.verifyAndAttestOnChainV2(quote, 0, mode == 1);
                assertTrue(accepted);
                assertEq(explicitJournal, journal);
                assertEq(explicitBody, body);
            }
        }
    }

    function testV2BlocksHistoricalReceiptBeforeLiveRouterInBothModes() public {
        for (uint256 mode; mode < 2; ++mode) {
            AutomataDcapAttestationV2 isolated = new AutomataDcapAttestationV2(address(this));
            isolated.setBp(0);
            isolated.setZkVerifierV2(ZkCoProcessorType.RiscZero, address(verifier));
            isolated.addVerifyRoute(ZkCoProcessorType.RiscZero, 0x2f34b762, address(verifier));
            isolated.addProgramIdentifierV2(ZkCoProcessorType.RiscZero, OldReceipt.IMAGE_ID, mode == 1);
            if (mode == 0) isolated.setDefaultProgramIdentifierV2(ZkCoProcessorType.RiscZero, OldReceipt.IMAGE_ID);
            (bool ok, bytes memory reason) = isolated.verifyAndAttestWithZKProofV2(
                OldReceipt.JOURNAL, ZkCoProcessorType.RiscZero, OldReceipt.SEAL, OldReceipt.IMAGE_ID, 0, mode == 1
            );
            assertFalse(ok);
            assertEq(string(reason), "ZK Verifier is not configured");
            isolated.freezeVerifyRoute(ZkCoProcessorType.RiscZero, bytes4(OldReceipt.SEAL));
            vm.expectRevert(abi.encodeWithSignature("ZK_Route_Frozen(uint8,bytes4)", uint8(1), bytes4(OldReceipt.SEAL)));
            isolated.verifyAndAttestWithZKProofV2(
                OldReceipt.JOURNAL, ZkCoProcessorType.RiscZero, OldReceipt.SEAL, OldReceipt.IMAGE_ID, 0, mode == 1
            );
        }
    }
}
