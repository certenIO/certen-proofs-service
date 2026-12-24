package verify

import (
	"os"
	"os/exec"
	"syscall"
)

// apart starts a program without a network: in a network of its own, that has no way out.
func apart() *syscall.SysProcAttr {
	id := func(n int) []syscall.SysProcIDMap {
		return []syscall.SysProcIDMap{{ContainerID: n, HostID: n, Size: 1}}
	}
	return &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET, UidMappings: id(os.Getuid()), GidMappings: id(os.Getgid())}
}

// Apart is whether this machine lets us do so. Docker's usual rules do not.
func Apart() bool {
	c := exec.Command("true")
	c.SysProcAttr = apart()
	return c.Run() == nil
}
