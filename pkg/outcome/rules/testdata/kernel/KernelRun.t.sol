// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {CertenKernel} from "../src/CertenKernel.sol";

interface Vm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function load(address, bytes32) external view returns (bytes32);
    function writeFile(string calldata, string calldata) external;
    function writeLine(string calldata, string calldata) external;
    function envString(string calldata) external view returns (string memory);
    function toString(address) external pure returns (string memory);
    function toString(uint256) external pure returns (string memory);
    function toString(bytes32) external pure returns (string memory);
}

/// Accepts every leaf. N makes the code hash of each one different.
contract Yes {
    uint256 immutable N;

    constructor(uint256 n) {
        N = n;
    }

    function verifyLeaf(bytes32, bytes calldata) external view returns (bool) {
        return N > 0;
    }
}

/// Drives the real kernel and writes what it logged and what its slots 2 to 9 hold after every CONTROL. Nothing here knows how the
/// kernel fills its slots: the changes are its VerifierAdded and VerifierRemoved logs, the slots are read with vm.load.
contract KernelRun {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string constant OUT = "./out/kernel_slots.json";

    address[6] v;
    CertenKernel k;
    uint256 n;
    uint256 rnd;
    bool firstScenario = true;
    bool firstControl;
    uint8[] kinds;
    address[] addrs;

    function test_write() external {
        for (uint256 i; i < 6; ++i) v[i] = address(new Yes(i + 1));
        vm.writeFile(OUT, "");
        line(string.concat('{"format":"certen-kernel-slots/1","kernelSource":"', vm.envString("KERNEL_SHA256"), '","scenarios":['));

        begin("add B, remove A, later add C", 1);
        one(1, 1, 0);
        one(2, 0, 1);
        one(1, 2, 1);
        end();

        begin("one CONTROL removes A and adds it again", 1);
        op(2, 0);
        op(1, 0);
        go(0);
        one(1, 1, 0);
        end();

        begin("a full set: one CONTROL removes the second and adds a fifth", 4);
        op(2, 1);
        op(1, 4);
        go(0);
        end();

        begin("removes two, adds two in the other order, and sets a helper", 3);
        op(2, 0);
        op(2, 1);
        op(3, 5);
        op(1, 1);
        go(2);
        one(1, 0, 2);
        one(2, 2, 1);
        end();

        begin("a CONTROL that changes nothing", 2);
        go(0);
        one(2, 0, 1);
        go(1);
        end();

        for (uint256 s; s < 12; ++s) {
            rnd = uint256(keccak256(abi.encode("kernel run", s)));
            begin(string.concat("random ", vm.toString(s)), 1 + next(4));
            for (uint256 c; c < 8; ++c) {
                randomControl();
            }
            end();
        }
        line("]}");
    }

    /// Up to four changes the kernel should accept. Only what it was asked is followed here, as membership; where it puts a verifier is
    /// read from its slots afterwards.
    function randomControl() internal {
        bool[6] memory member;
        uint256 size;
        (address[4] memory a,) = k.verifiers();
        for (uint256 i; i < 6; ++i) {
            for (uint256 j; j < 4; ++j) {
                if (a[j] == v[i]) (member[i], size) = (true, size + 1);
            }
        }
        uint256 by = next(6);
        while (!member[by]) by = (by + 1) % 6;
        uint256 ops = 1 + next(4);
        for (uint256 o; o < ops; ++o) {
            uint256 i = next(6);
            if (member[i] && i != by) {
                op(2, i);
                (member[i], size) = (false, size - 1);
            } else if (!member[i] && size < 4) {
                op(1, i);
                (member[i], size) = (true, size + 1);
            }
        }
        go(by);
    }

    function next(uint256 m) internal returns (uint256) {
        rnd = uint256(keccak256(abi.encode(rnd)));
        return rnd % m;
    }

    function line(string memory s) internal {
        vm.writeLine(OUT, s);
    }

    function begin(string memory name, uint256 launch) internal {
        address[] memory x = new address[](launch);
        bytes32[] memory h = new bytes32[](launch);
        string memory l;
        for (uint256 i; i < launch; ++i) {
            x[i] = v[i];
            h[i] = v[i].codehash;
            l = string.concat(l, i == 0 ? "" : ",", pair(v[i], v[i].codehash));
        }
        k = new CertenKernel("acc://x.acme/p", "acc://x.acme/c", x, h);
        line(
            string.concat(
                firstScenario ? "" : ",", '{"name":"', name, '","launch":[', l, '],"slots":', slots(), ',"controls":['
            )
        );
        firstScenario = false;
        firstControl = true;
    }

    function end() internal {
        line("]}");
    }

    function op(uint8 kind, uint256 i) internal {
        kinds.push(kind);
        addrs.push(v[i]);
    }

    function one(uint8 kind, uint256 i, uint256 by) internal {
        op(kind, i);
        go(by);
    }

    /// Sends the CONTROL that was put together. One the kernel refuses leaves no line.
    function go(uint256 by) internal {
        CertenKernel.Op[] memory o = new CertenKernel.Op[](kinds.length);
        for (uint256 i; i < o.length; ++i) {
            o[i] = CertenKernel.Op(kinds[i], addrs[i], kinds[i] == 2 ? bytes32(0) : addrs[i].codehash);
        }
        delete kinds;
        delete addrs;
        CertenKernel.Fields memory f;
        f.derivationVersion = 1;
        f.txHash = keccak256(abi.encode("tx", ++n));
        f.notAfter = uint64(block.timestamp + 10);
        f.epoch = k.epoch();
        vm.recordLogs();
        try k.control(f, o, salt(n), v[by], "") {
            report(vm.getRecordedLogs(), salt(n));
        } catch {
            vm.getRecordedLogs();
        }
    }

    function salt(uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode("salt", i));
    }

    function report(Vm.Log[] memory logs, bytes32 s) internal {
        string memory changes;
        bool some;
        for (uint256 i; i < logs.length; ++i) {
            bytes32 t = logs[i].topics[0];
            string memory c;
            if (t == CertenKernel.VerifierAdded.selector) {
                c = string.concat('{"add":', pair(address(uint160(uint256(logs[i].topics[1]))), bytes32(logs[i].data)), "}");
            } else if (t == CertenKernel.VerifierRemoved.selector) {
                c = string.concat('{"remove":"', hexOf(address(uint160(uint256(logs[i].topics[1])))), '"}');
            } else {
                continue;
            }
            changes = string.concat(changes, some ? "," : "", c);
            some = true;
        }
        Vm.Log memory last = logs[logs.length - 1];
        require(last.topics[0] == CertenKernel.ControlApplied.selector, "last log");
        (bytes32 leaf, bytes32 epoch) = abi.decode(last.data, (bytes32, bytes32));
        require(epoch == vm.load(address(k), bytes32(uint256(1))), "epoch");
        line(
            string.concat(
                string.concat(firstControl ? "" : ",", '{"txHash":"', vm.toString(last.topics[1]), '","leaf":"', vm.toString(leaf)),
                string.concat('","verifier":"', hexOf(address(uint160(uint256(last.topics[2])))), '","newEpoch":"'),
                string.concat(vm.toString(epoch), '","salt":"', vm.toString(s), '","changes":[', changes, '],"slots":', slots(), "}")
            )
        );
        firstControl = false;
    }

    function slots() internal view returns (string memory s) {
        for (uint256 i; i < 4; ++i) {
            address a = address(uint160(uint256(vm.load(address(k), bytes32(2 + i)))));
            s = string.concat(s, i == 0 ? "[" : ",", pair(a, vm.load(address(k), bytes32(6 + i))));
        }
        s = string.concat(s, "]");
    }

    /// An empty slot, zero in both words, is written as two empty strings.
    function pair(address a, bytes32 h) internal pure returns (string memory) {
        if (a == address(0) && h == 0) return '{"address":"","codeHash":""}';
        return string.concat('{"address":"', hexOf(a), '","codeHash":"', vm.toString(h), '"}');
    }

    /// Lower case: the checksum case of vm.toString is not used in the evidence.
    function hexOf(address a) internal pure returns (string memory) {
        bytes memory b = bytes(vm.toString(a));
        for (uint256 i; i < b.length; ++i) {
            if (b[i] >= "A" && b[i] <= "F") b[i] = bytes1(uint8(b[i]) + 32);
        }
        return string(b);
    }
}
