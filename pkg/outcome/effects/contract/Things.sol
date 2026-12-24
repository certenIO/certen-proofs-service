// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @dev For the tests only: a token, a contract with a slot that no getter shows (and a getter that lies about it), and one that emits what it is told.
contract Things {
    mapping(address => uint256) public balanceOf; // slot 0
    uint256 private hidden; // slot 1

    event Noted(uint256 value);

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function put(uint256 v) external {
        hidden = v;
    }

    function shown() external pure returns (uint256) {
        return 7;
    }

    function note(uint256 v) external {
        emit Noted(v);
    }
}

/// @dev Makes calls one after the other in one transaction: how a stranger wraps an execution.
contract Wrapper {
    function run(address[] calldata to, bytes[] calldata data) external {
        for (uint256 i = 0; i < to.length; ++i) {
            (bool ok, bytes memory out) = to[i].call(data[i]);
            if (!ok) assembly { revert(add(out, 32), mload(out)) }
        }
    }
}
