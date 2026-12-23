// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
import {ServiceRules as Rules} from "../src/ServiceRules.sol";
import {TyphoonTreasury} from "../src/TyphoonTreasury.sol";
import {IERC20} from "../src/IVeil.sol";

interface VmServices {
    function prank(address) external;
    function expectRevert(bytes calldata reason) external;
}

contract TestAsset {
    uint256 public amount;

    function transfer(address dest, uint256 value) external returns (bool) {
        if (dest == address(5)) return false;
        amount += value;
        return true;
    }
}

contract ServicesTest {
    VmServices constant vm = VmServices(address(uint160(uint256(keccak256("hevm cheat code")))));

    function decide(uint256[] calldata p, uint256 to, uint32 domain, uint128 value)
        external
        pure
        returns (Rules.Decision memory)
    {
        return Rules.bridge(p, to, domain, value);
    }

    function service() private pure returns (uint256[] memory p) {
        p = new uint256[](39);
        p[0] = 6;
        p[2] = 100;
        p[4] = 2;
        p[34] = 1;
        p[35] = 1;
        p[36] = 77;
        p[37] = 100;
        p[38] = 25;
    }

    function testExactApprovalAndPurchaseBoundaries() public {
        uint256[] memory p = service();
        require(!this.decide(p, 77, 6, 25).needsApproval);
        require(this.decide(p, 77, 6, 26).needsApproval);
        require(this.decide(p, 77, 6, 100).needsApproval);
        vm.expectRevert("TY_SERVICE_MAX_PER_PURCHASE");
        this.decide(p, 77, 6, 101);
        vm.expectRevert("TY_SERVICE_WRONG_CHAIN");
        this.decide(p, 77, 5, 25);
        vm.expectRevert("TY_WITHDRAW_NOT_ALLOWED");
        this.decide(p, 78, 6, 5);
    }

    function testDuplicateRecipientsUseTightestCap() public {
        uint256[] memory p = new uint256[](39);
        p[0] = 6;
        p[2] = 100;
        p[4] = 3;
        p[33] = 2;
        p[34] = 77;
        p[36] = 77;
        p[37] = 5;
        require(this.decide(p, 77, 6, 5).recipientLimit == 5);
        vm.expectRevert("TY_RECIPIENT_MAX_PER_TX");
        this.decide(p, 77, 6, 6);
        vm.expectRevert("TY_RECIPIENT");
        this.decide(p, 78, 6, 1);
    }

    function testTreasuryHandoffCancelAndWithdraw() public {
        TyphoonTreasury t = new TyphoonTreasury(address(this));
        TestAsset asset = new TestAsset();
        IERC20 token = IERC20(address(asset));
        t.transferOwnership(address(2));
        vm.expectRevert("TY_NOT_OWNER");
        vm.prank(address(2));
        t.withdraw(token, address(3), 7);
        t.transferOwnership(address(0));
        vm.expectRevert("TY_NOT_PENDING_OWNER");
        vm.prank(address(2));
        t.acceptOwnership();
        t.transferOwnership(address(2));
        vm.prank(address(2));
        t.acceptOwnership();
        vm.expectRevert("TY_NOT_OWNER");
        t.withdraw(token, address(3), 7);
        vm.expectRevert("TY_TRANSFER_FAILED");
        vm.prank(address(2));
        t.withdraw(token, address(5), 7);
        vm.prank(address(2));
        t.withdraw(token, address(3), 7);
        require(asset.amount() == 7);
    }
}
