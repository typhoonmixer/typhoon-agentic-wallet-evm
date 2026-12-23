// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
import {CairoVectors as Ref} from "./CairoVectors.sol";
import {TradingRules} from "../src/TradingRules.sol";
import {Guardrails} from "../src/Guardrails.sol";

contract CairoReferenceTest {
    function step(
        uint256[] calldata p,
        uint256[11] memory prev,
        uint256 height,
        uint256 token,
        uint256 amount,
        uint256[] calldata expected
    ) external pure returns (uint256[11] memory) {
        Guardrails.charge(p, prev, token, amount, 0x0b0b, false, height);
        require(expected.length == 11);
        for (uint256 i = 0; i < 11; i++) require(prev[i] == expected[i], "Cairo spend state mismatch");
        return prev;
    }

    function testCairoSpendingTrace() public view {
        uint256[11] memory state;
        uint256[] memory p = Ref.policy();
        state = this.step(p, state, 1000, 1500, 150, Ref.s1());
        state = this.step(p, state, 1020, 2940, 1, Ref.s2());
        state = this.step(p, state, 1099, 1500, 150, Ref.s3());
        this.step(p, state, 1100, 2940, 1, Ref.s4());
    }

    function testCairoRemoveAndRestoreRule() public view {
        uint256[11] memory state;
        uint256[] memory p = Ref.policy();
        state = this.step(p, state, 1000, 1500, 150, Ref.s1());
        state = this.step(Ref.wbtcOnly(), state, 1005, 2940, 1, Ref.s5());
        this.step(p, state, 1006, 1500, 150, Ref.s6());
    }

    function testCairoWindowChanges() public view {
        uint256[11] memory state;
        uint256[] memory p = Ref.policy();
        state = this.step(p, state, 1000, 1500, 150, Ref.s1());
        p[2] = 1000;
        state = this.step(p, state, 1100, 1500, 80, Ref.s7());
        uint256[11] memory last = this.step(p, state, 1999, 1500, 70, Ref.s8());
        this.step(p, last, 2000, 1500, 150, Ref.s9());
        p[2] = 10;
        this.step(p, state, 1110, 1500, 150, Ref.s10());
    }

    function testCairoTighterRules() public pure {
        uint256[] memory a = Ref.ra();
        uint256[] memory b = Ref.rb();
        uint256[] memory result = TradingRules.effective(a, b, 10, 11);
        require(keccak256(abi.encode(result)) == keccak256(abi.encode(Ref.rc())));
        // b has no delay. Force comparison at savedAt with a nonzero delay
        // on the earlier rules, keeping the same maximum delay in the result.
        b[1] = 1;
        result = TradingRules.effective(b, a, 10, 10);
        require(keccak256(abi.encode(result)) == keccak256(abi.encode(Ref.rd())));
    }
}
