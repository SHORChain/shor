// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
import "../src/ShorSettlement.sol";

interface Vm { function prank(address) external; function expectRevert(bytes4) external; function warp(uint256) external; function assume(bool) external; }

contract ShorSettlementTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    ShorSettlement s; address seq = address(0xA11CE); address other = address(0xB0B); address next = address(0xCAFE);
    bytes32 constant CID = keccak256("shor-l3-1"); bytes32 constant R1 = bytes32(uint256(1)); bytes32 constant R2 = bytes32(uint256(2));

    function setUp() public { s = new ShorSettlement(seq, CID); }
    function post(uint256 i, uint64 a, uint64 b) internal { vm.prank(seq); s.postBatch(i, a, b, R1, R2); }

    function testStartsEmpty() public view {
        require(s.batchCount() == 0 && s.lastHeight() == 0 && s.head() == CID && s.sequencer() == seq && s.chainId() == CID, "empty");
    }
    function testConstructorRejectsZero() public {
        vm.expectRevert(ShorSettlement.ZeroAddress.selector); new ShorSettlement(address(0), CID);
    }
    function testPostsAndChains() public {
        vm.warp(1000); post(0, 1, 75);
        ShorSettlement.Batch memory b = s.batch(0);
        bytes32 h0 = keccak256(abi.encode(CID, uint256(0), uint64(1), uint64(75), R1, R2));
        require(b.fromHeight == 1 && b.toHeight == 75 && b.postedAt == 1000 && b.blocksRoot == R1 && b.stateRoot == R2 && b.chainHash == h0, "batch 0");
        post(1, 76, 150);
        bytes32 h1 = keccak256(abi.encode(h0, uint256(1), uint64(76), uint64(150), R1, R2));
        require(s.batchCount() == 2 && s.lastHeight() == 150 && s.head() == h1 && s.batch(1).chainHash == h1, "batch 1");
    }
    function testOnlySequencer() public {
        vm.prank(other); vm.expectRevert(ShorSettlement.NotSequencer.selector); s.postBatch(0, 1, 10, R1, R2);
    }
    function testRejectsWrongIndex() public {
        vm.prank(seq); vm.expectRevert(ShorSettlement.BadIndex.selector); s.postBatch(1, 1, 10, R1, R2);
        post(0, 1, 10);
        vm.prank(seq); vm.expectRevert(ShorSettlement.BadIndex.selector); s.postBatch(0, 11, 20, R1, R2);
    }
    function testRejectsGapOverlapAndReversedRange() public {
        vm.prank(seq); vm.expectRevert(ShorSettlement.BadRange.selector); s.postBatch(0, 0, 10, R1, R2);   // heights start at 1
        vm.prank(seq); vm.expectRevert(ShorSettlement.BadRange.selector); s.postBatch(0, 10, 9, R1, R2);   // reversed
        post(0, 1, 10);
        vm.prank(seq); vm.expectRevert(ShorSettlement.BadRange.selector); s.postBatch(1, 12, 20, R1, R2);  // gap
        vm.prank(seq); vm.expectRevert(ShorSettlement.BadRange.selector); s.postBatch(1, 10, 20, R1, R2);  // overlap
        vm.prank(seq); vm.expectRevert(ShorSettlement.BadRange.selector); s.postBatch(1, 1, 10, R1, R2);   // replay
    }
    function testFirstBatchMayStartAboveOne() public {
        post(0, 500, 574); require(s.lastHeight() == 574, "resume"); post(1, 575, 575); require(s.lastHeight() == 575, "single block batch");
    }
    function testRejectsEmptyRoots() public {
        vm.prank(seq); vm.expectRevert(ShorSettlement.EmptyRoot.selector); s.postBatch(0, 1, 10, bytes32(0), R2);
        vm.prank(seq); vm.expectRevert(ShorSettlement.EmptyRoot.selector); s.postBatch(0, 1, 10, R1, bytes32(0));
    }
    function testSequencerHandover() public {
        vm.prank(other); vm.expectRevert(ShorSettlement.NotSequencer.selector); s.proposeSequencer(next);
        vm.prank(seq); vm.expectRevert(ShorSettlement.ZeroAddress.selector); s.proposeSequencer(address(0));
        vm.prank(seq); s.proposeSequencer(next);
        require(s.sequencer() == seq && s.pendingSequencer() == next, "pending");
        vm.prank(other); vm.expectRevert(ShorSettlement.NotPending.selector); s.acceptSequencer();
        vm.prank(next); s.acceptSequencer();
        require(s.sequencer() == next && s.pendingSequencer() == address(0), "accepted");
        vm.prank(seq); vm.expectRevert(ShorSettlement.NotSequencer.selector); s.postBatch(0, 1, 10, R1, R2);
        vm.prank(next); s.postBatch(0, 1, 10, R1, R2); require(s.batchCount() == 1, "new sequencer posts");
    }
    /// any sequence of well-formed batches keeps the range contiguous and the head equal to the recomputed chain
    function testFuzzChain(uint64 start, uint8[6] memory lens, bytes32 seed) public {
        vm.assume(start > 0 && start < type(uint64).max - 2000);
        uint64 from = start; bytes32 h = CID;
        for (uint256 i = 0; i < lens.length; i++) {
            uint64 to = from + lens[i]; bytes32 br = keccak256(abi.encode(seed, i, "b")); bytes32 sr = keccak256(abi.encode(seed, i, "s"));
            vm.prank(seq); s.postBatch(i, from, to, br, sr);
            h = keccak256(abi.encode(h, i, from, to, br, sr));
            require(s.head() == h && s.lastHeight() == to && s.batchCount() == i + 1, "chain");
            from = to + 1;
        }
    }
}
