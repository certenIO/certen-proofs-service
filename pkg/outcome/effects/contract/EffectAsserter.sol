// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title EffectAsserter - checks that a batch did what its signers wanted (C07 WP5, DESIGN section 7)
/// @notice A kernel's batch ends with calls to this contract. A check that fails reverts, and the kernel then undoes the whole batch.
///         It has no owner, no storage and no way to pay out. It sees final values and not changes, and only what a contract tells of itself:
///         a storage slot without a getter, or an event, is declared with `declare` and checked afterwards from the chain's proofs.
contract EffectAsserter {
    error Outside(uint256 value, uint256 min, uint256 max);
    error NoAnswer(address target);
    error OtherAnswer(bytes32 got, bytes32 want);

    /// @notice The balance of `who` in the chain's own coin is from `min` to `max`.
    function nativeBalance(address who, uint256 min, uint256 max) external view {
        _within(who.balance, min, max);
    }

    /// @notice The balance of `who` in an ERC-20 token is from `min` to `max`.
    function tokenBalance(address token, address who, uint256 min, uint256 max) external view {
        bytes memory out = _ask(token, abi.encodeWithSignature("balanceOf(address)", who));
        if (out.length != 32) revert NoAnswer(token);
        _within(abi.decode(out, (uint256)), min, max);
    }

    /// @notice The answer of `target` to `question` has the hash `answerHash` (keccak256 of the returned bytes).
    function answers(address target, bytes calldata question, bytes32 answerHash) external view {
        bytes32 got = keccak256(_ask(target, question));
        if (got != answerHash) revert OtherAnswer(got, answerHash);
    }

    /// @notice Carries the bytes of a certen-effects/1 declaration in the signed batch. It checks nothing.
    function declare(bytes calldata declaration) external pure {}

    function _within(uint256 value, uint256 min, uint256 max) private pure {
        if (value < min || value > max) revert Outside(value, min, max);
    }

    /// @dev An address without code answers every call with nothing: that is no answer.
    function _ask(address target, bytes memory question) private view returns (bytes memory out) {
        bool ok;
        if (target.code.length != 0) (ok, out) = target.staticcall(question);
        if (!ok) revert NoAnswer(target);
    }
}
