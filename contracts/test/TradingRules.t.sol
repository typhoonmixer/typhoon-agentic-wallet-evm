// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
import {TradingRules as T} from "../src/TradingRules.sol";

interface VmRules {
    function expectRevert(bytes calldata reason) external;
}

contract TradingRulesTest {
    VmRules constant vm = VmRules(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 constant ONE = 1 << 128;

    function rules(uint256 n, uint256 start) internal pure returns (uint256[] memory r) {
        r = new uint256[](32 + n);
        r[1] = 3600;
        r[6] = 10000000;
        r[8] = 3;
        r[9] = 500;
        r[31] = n;
        for (uint256 i; i < n; i++) r[32 + i] = start + i;
    }

    function check(uint256[] memory r) external pure {
        T.validate(r);
    }

    function checkFloor(uint128 minimum, bool buy) external pure {
        T.Mark memory m = T.Mark(2 * ONE, ONE, ONE, 0, 0, true, false);
        T.checkMarket(rules(1, 1), m, address(1), 100, minimum, buy);
    }

    function testTradingPolicyRefusesMalformedFields() public {
        uint256[15] memory index = [uint256(0), 1, 4, 5, 6, 7, 8, 9, 12, 13, 16, 21, 23, 27, 30];
        uint256[15] memory bad = [uint256(64), 2592001, 10001, 1, 0, 10001, 9, 1001, 86400, 1, 10000, 1001, 1, 1, 10000];
        for (uint256 i; i < index.length; i++) {
            uint256[] memory r = rules(1, 1);
            r[index[i]] = bad[i];
            vm.expectRevert("TY_GUARDRAILS_MALFORMED");
            this.check(r);
        }
    }

    function testCoolOffBoundaryAndIntersection() public pure {
        uint256[] memory a = rules(2, 1);
        uint256[] memory b = rules(2, 2);
        b[2] = 100;
        b[3] = 50;
        b[17] = 1;
        b[12] = 600;
        b[0] = 4;
        uint256[] memory r = T.effective(a, b, 100, 3699);
        require(!T.mayBuy(r, 1) && T.mayBuy(r, 2) && !T.mayBuy(r, 3));
        require(r[3] == 50 && r[17] == 0 && r[12] == 0 && r[0] == 0);
        r = T.effective(a, b, 100, 3700);
        require(T.mayBuy(r, 3) && r[17] == 1 && r[12] == 600);
        require(T.effective(a, new uint256[](0), 100, 3699).length == a.length);
    }

    function testEmptyAllowAndBlockAndLongUnion() public pure {
        uint256[] memory a = rules(0, 1);
        require(!T.mayBuy(a, 1));
        a[0] = 1;
        require(T.mayBuy(a, 1));
        a = rules(12, 1);
        uint256[] memory b = rules(1, 13);
        a[0] = 1;
        b[0] = 1;
        uint256[] memory r = T.effective(a, b, 0, 2);
        require(r[31] == 0 && !T.mayBuy(r, 20));
    }

    function testFloorUsesLesserOfValueAndMarkOnBuys() public {
        this.checkFloor(95, true);
        vm.expectRevert("TY_MIN_OUT_TOO_LOW");
        this.checkFloor(94, true);
        this.checkFloor(190, false);
        vm.expectRevert("TY_MIN_OUT_TOO_LOW");
        this.checkFloor(189, false);
    }

    function testStopsAndThresholdEquality() public pure {
        uint256[] memory r = rules(1, 1);
        r[20] = 1000;
        r[21] = 10;
        T.Mark memory m = T.Mark(100, 100, 99, 5, 800, true, true);
        require(T.initialStop(r, m) == 95);
        T.Position memory p = T.Position(100, 120, 95, 0, 1000);
        require(!T.hit(r, p, m, 1));
        r[30] = 2000;
        require(T.hit(r, p, m, 1));
        r[30] = 0;
        r[22] = 2000;
        require(T.raisedStop(r, p) == 100);
        r[23] = 1500;
        r[24] = 500;
        require(T.raisedStop(r, p) == 114);
        require(T.hit(r, p, m, 1));
    }

    function testFuzzRounding(uint64 a, uint128 price) public pure {
        uint256 prod = uint256(a) * price;
        require(T.usd(a, price, 6, true) == (prod + ONE - 1) / ONE);
        require(T.usd(a, price, 6, false) == prod / ONE);
    }

    function testExactWideProductComparison() public pure {
        uint256 max = type(uint256).max;
        require(T.ge(max, max, max, max));
        require(!T.ge(max, max - 1, max, max));
        require(T.ge(max, max - 1, max - 1, max - 1));
    }

    function decide(uint256[] memory r, T.BuyState memory book) external pure returns (T.Approval) {
        T.Mark memory m = T.Mark(ONE, ONE, ONE, 0, 800, true, true);
        return T.checkBuy(r, m, book, T.Buy(address(1), 100, 95, 10, 6));
    }

    function testSoftLimitsOrderedAndDailyBoundary() public view {
        uint256[] memory r = rules(1, 1);
        T.BuyState memory book;
        book.equity = 1000;
        book.highWater = 1000;
        book.openingEquity = 1000;
        r[10] = 50;
        r[11] = 100;
        book.fee = 5;
        book.reenterAt = 11;
        book.pausedUntil = 12;
        require(this.decide(r, book) == T.Approval.LossStreak);
        book.fee = 6;
        require(this.decide(r, book) == T.Approval.DailyLoss);
        book.fee = 5;
        book.pausedUntil = 10;
        require(this.decide(r, book) == T.Approval.Reentry);
        book.reenterAt = 10;
        require(this.decide(r, book) == T.Approval.Manual);
        r[0] = 4;
        r[2] = 100;
        require(this.decide(r, book) == T.Approval.None);
    }

    function testHardLimitsCannotBeOverriddenByAuto() public {
        uint256[] memory r = rules(1, 1);
        r[0] = 4;
        r[2] = 1000;
        T.BuyState memory book;
        book.equity = 1000;
        book.highWater = 1000;
        book.exitFirst = true;
        vm.expectRevert("TY_STOP_HIT");
        this.decide(r, book);
        book.exitFirst = false;
        book.count = 3;
        vm.expectRevert("TY_MAX_POSITIONS");
        this.decide(r, book);
        book.count = 0;
        r[7] = 999;
        vm.expectRevert("TY_MAX_EXPOSURE");
        this.decide(r, book);
        r[7] = 1000;
        r[3] = 99;
        vm.expectRevert("TY_POSITION_TOO_LARGE");
        this.decide(r, book);
        r[3] = 100;
        r[16] = 50;
        vm.expectRevert("TY_DRAWDOWN_STOP");
        this.decide(r, book);
        book.currentQty = 90;
        book.currentCost = 100;
        vm.expectRevert("TY_AVERAGING_DOWN");
        this.decide(r, book);
    }
}
