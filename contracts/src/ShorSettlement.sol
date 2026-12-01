// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title ShorSettlement
/// @notice Settlement contract for SHOR Chain, a quantum-resistant layer 3, on Elysium.
/// The sequencer posts one commitment per batch of layer 3 blocks: the range of heights, a SHA3-256 Merkle root
/// over the block hashes in that range, and a SHA3-256 root of the account state after the last block.
/// Batches form a hash chain, so a later batch commits to every earlier one, and heights can never be reused or skipped.
/// @dev This contract holds no funds and has no bridge. It is a public, append-only record that anyone can check a
/// SHOR node against. The roots are produced with SHA3-256 off chain and stored here as opaque 32-byte values.
contract ShorSettlement {
    struct Batch {
        uint64 fromHeight;   // first layer 3 block in the batch
        uint64 toHeight;     // last layer 3 block in the batch
        uint64 postedAt;     // Elysium timestamp
        bytes32 blocksRoot;  // SHA3-256 Merkle root of the block hashes fromHeight..toHeight
        bytes32 stateRoot;   // SHA3-256 root of the account state after toHeight
        bytes32 chainHash;   // keccak256(previous chainHash, index, fromHeight, toHeight, blocksRoot, stateRoot)
    }

    error NotSequencer();
    error NotPending();
    error BadIndex();
    error BadRange();
    error EmptyRoot();
    error ZeroAddress();

    event BatchPosted(uint256 indexed index, uint64 fromHeight, uint64 toHeight, bytes32 blocksRoot, bytes32 stateRoot, bytes32 chainHash);
    event SequencerProposed(address indexed current, address indexed proposed);
    event SequencerChanged(address indexed previous, address indexed current);

    /// @notice Identifier of the layer 3 this contract settles, e.g. keccak256("shor-l3-1").
    bytes32 public immutable chainId;
    address public sequencer;
    address public pendingSequencer;
    Batch[] private _batches;

    constructor(address sequencer_, bytes32 chainId_) {
        if (sequencer_ == address(0)) revert ZeroAddress();
        sequencer = sequencer_;
        chainId = chainId_;
        emit SequencerChanged(address(0), sequencer_);
    }

    modifier onlySequencer() {
        if (msg.sender != sequencer) revert NotSequencer();
        _;
    }

    /// @notice Post the next batch. `index` must be the next batch number and `fromHeight` must follow the last settled height.
    function postBatch(uint256 index, uint64 fromHeight, uint64 toHeight, bytes32 blocksRoot, bytes32 stateRoot) external onlySequencer {
        uint256 n = _batches.length;
        if (index != n) revert BadIndex();
        if (toHeight < fromHeight) revert BadRange();
        if (n == 0) { if (fromHeight == 0) revert BadRange(); }               // heights start at 1
        else if (fromHeight != _batches[n - 1].toHeight + 1) revert BadRange();
        if (blocksRoot == bytes32(0) || stateRoot == bytes32(0)) revert EmptyRoot();
        bytes32 prev = n == 0 ? chainId : _batches[n - 1].chainHash;
        bytes32 ch = keccak256(abi.encode(prev, index, fromHeight, toHeight, blocksRoot, stateRoot));
        _batches.push(Batch(fromHeight, toHeight, uint64(block.timestamp), blocksRoot, stateRoot, ch));
        emit BatchPosted(index, fromHeight, toHeight, blocksRoot, stateRoot, ch);
    }

    function batchCount() external view returns (uint256) { return _batches.length; }

    /// @notice Last layer 3 height that has been settled, 0 before the first batch.
    function lastHeight() external view returns (uint64) {
        uint256 n = _batches.length;
        return n == 0 ? 0 : _batches[n - 1].toHeight;
    }

    function batch(uint256 index) external view returns (Batch memory) { return _batches[index]; }

    /// @notice Head of the batch hash chain, the chain id before the first batch.
    function head() external view returns (bytes32) {
        uint256 n = _batches.length;
        return n == 0 ? chainId : _batches[n - 1].chainHash;
    }

    /// @notice Hand the sequencer role over in two steps, so it cannot be sent to an address nobody controls.
    function proposeSequencer(address next) external onlySequencer {
        if (next == address(0)) revert ZeroAddress();
        pendingSequencer = next;
        emit SequencerProposed(sequencer, next);
    }

    function acceptSequencer() external {
        if (msg.sender != pendingSequencer) revert NotPending();
        emit SequencerChanged(sequencer, msg.sender);
        sequencer = msg.sender;
        pendingSequencer = address(0);
    }
}
