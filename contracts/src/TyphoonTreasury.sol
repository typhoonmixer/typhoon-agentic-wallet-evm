// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC20} from "./IVeil.sol";

/// ERC-20 fee custody and two-step ownership, following treasury.cairo.
/// Ownership changes do not transfer assets. No general call or proxy fallback.
contract TyphoonTreasury {
    address public owner;
    address public pendingOwner;
    event Withdrawn(address indexed token, address indexed to, uint256 amount);
    event OwnershipTransferStarted(address indexed owner, address indexed pendingOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed owner);

    constructor(address owner_) {
        require(owner_ != address(0), "TY_ZERO_ADDRESS");
        owner = owner_;
    }
    modifier onlyOwner() {
        require(msg.sender == owner, "TY_NOT_OWNER");
        _;
    }

    function transferOwnership(address next) external onlyOwner {
        pendingOwner = next;
        emit OwnershipTransferStarted(owner, next);
    }

    function acceptOwnership() external {
        require(pendingOwner != address(0) && msg.sender == pendingOwner, "TY_NOT_PENDING_OWNER");
        emit OwnershipTransferred(owner, msg.sender);
        owner = msg.sender;
        delete pendingOwner;
    }

    function withdraw(IERC20 token, address to, uint256 amount) external onlyOwner {
        require(to != address(0), "TY_ZERO_ADDRESS");
        require(token.transfer(to, amount), "TY_TRANSFER_FAILED");
        emit Withdrawn(address(token), to, amount);
    }
}
