//go:build !linux

package verify

import "syscall"

func apart() *syscall.SysProcAttr { return nil }

// Apart is whether this machine lets us start a program without a network.
func Apart() bool { return false }
