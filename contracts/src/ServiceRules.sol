// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Guardrails} from "./Guardrails.sol";

/// Local policy decisions. Caller supplies only validated policy words and
/// prices computed in the proof. Never route an EVM transfer as a bridge.
library ServiceRules {
    uint256 constant BASE = 6;

    struct Decision {
        uint32 kind;
        bool needsApproval;
        uint128 recipientLimit;
    }

    function bridge(uint256[] calldata p, uint256 recipient, uint32 domain, uint128 totalUsd)
        internal
        pure
        returns (Decision memory d)
    {
        Guardrails.validate(p);
        require(recipient <= type(uint160).max, "TY_EVM_RECIPIENT_TOO_WIDE");
        uint256 countAt = 34 + 2 * p[33];
        if (p[0] != 5) {
            for (uint256 i = 0; i < p[countAt]; i++) {
                uint256 at = countAt + 1 + 4 * i;
                if (p[at + 1] != recipient) continue;
                require(domain == BASE, "TY_SERVICE_WRONG_CHAIN");
                require(totalUsd <= p[at + 2], "TY_SERVICE_MAX_PER_PURCHASE");
                return Decision(uint32(p[at]), totalUsd > p[at + 3], 0);
            }
        }
        require(p[4] & 1 != 0, "TY_WITHDRAW_NOT_ALLOWED");
        uint256 cap = Guardrails.recipientLimit(p, recipient);
        require(cap == 0 || totalUsd <= cap, "TY_RECIPIENT_MAX_PER_TX");
        d.recipientLimit = uint128(cap);
    }
}
