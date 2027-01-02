// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Script} from "forge-std/Script.sol";
import {AutomataDcapAttestationV2} from "../contracts/AutomataDcapAttestationV2.sol";
import {ZkCoProcessorType} from "../contracts/AttestationEntrypointBase.sol";
import {TestReceipt} from "../lib/risc0-ethereum/contracts/test/TestReceiptV3_2.sol";
import {IRiscZeroVerifier} from "risc0/IRiscZeroVerifier.sol";

interface IR0Router {
    function verifiers(bytes4 selector) external view returns (address);
}

interface IR0Stop {
    function paused() external view returns (bool);
    function verifier() external view returns (address);
}

interface IR0Circuit {
    function SELECTOR() external view returns (bytes4);
    function VERSION() external view returns (string memory);
}

/// Operator-only migration for the already deployed Hoodi V2. No contract creation or global pause.
contract RotateRiscZeroV2 is Script {
    ZkCoProcessorType private constant R0 = ZkCoProcessorType.RiscZero;
    bytes4 internal constant PREVIOUS = 0xe71e6620;
    bytes4 internal constant CURRENT = 0x2f34b762;

    function rotate(
        AutomataDcapAttestationV2 entry,
        address owner,
        address router,
        bytes32[2] calldata previous,
        bytes32[2] calldata next
    ) external {
        require(block.chainid == 560048 && entry.owner() == owner && !entry.zkV2Paused(), "Wrong network or entry");
        require(entry.zkVerifierV2(R0) == router && entry.zkVerifierV2(R0, PREVIOUS) == router, "Old route mismatch");
        require(entry.zkVerifierV2(R0, CURRENT) == address(0), "Route already configured");
        require(next[0] != 0 && next[1] != 0 && next[0] != next[1], "Invalid IDs");
        require(next[0] != previous[1] && next[1] != previous[0], "Mode change");
        _checkPrograms(entry, previous);
        _checkRouter(router);

        vm.startBroadcast(owner);
        entry.freezeVerifyRoute(R0, PREVIOUS);
        for (uint256 i; i < 2; ++i) {
            if (next[i] != previous[i]) entry.addProgramIdentifierV2(R0, next[i], i == 1);
        }
        if (next[0] != previous[0]) entry.setDefaultProgramIdentifierV2(R0, next[0]);
        for (uint256 i; i < 2; ++i) {
            if (previous[i] != next[i]) entry.removeProgramIdentifierV2(R0, previous[i]);
        }
        _checkPrograms(entry, next);
        entry.addVerifyRoute(R0, CURRENT, router);
        vm.stopBroadcast();
        require(entry.zkVerifierV2(R0, CURRENT) == router, "New route mismatch");
    }

    function _checkPrograms(AutomataDcapAttestationV2 entry, bytes32[2] calldata ids) private view {
        require(entry.programIdentifiersV2(R0).length == 2 && entry.programIdentifierV2(R0) == ids[0], "ID drift");
        for (uint256 i; i < 2; ++i) {
            (bool registered, bool minimal) = entry.programModeV2(R0, ids[i]);
            require(registered && minimal == (i == 1), "Mode drift");
        }
    }

    function _checkRouter(address router) private view {
        // Official Hoodi v3.2.0 catalog. Do not skip the emergency stop by routing to the circuit directly.
        require(router == 0x32Db7dc407AC886807277636a1633A1381748DD8, "Wrong router");
        address stop = IR0Router(router).verifiers(CURRENT);
        require(stop == 0x34866EF17DD871DB8865E6f41BCEc8DBc876Ee50 && !IR0Stop(stop).paused(), "Invalid stop");
        address circuit = IR0Stop(stop).verifier();
        require(circuit == 0x1C41Bfb0C782a517B68ac7aD6e737aFE3f85d7d3, "Wrong circuit");
        require(IR0Circuit(circuit).SELECTOR() == CURRENT, "Wrong selector");
        require(keccak256(bytes(IR0Circuit(circuit).VERSION())) == keccak256("3.2.0"), "Wrong version");
        IRiscZeroVerifier(router).verify(TestReceipt.SEAL, TestReceipt.IMAGE_ID, sha256(TestReceipt.JOURNAL));
    }
}
