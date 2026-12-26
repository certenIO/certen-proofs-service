//go:build !windows

package chaingate

import (
	"os"
	"os/exec"
	"testing"
)

// A folder is free as soon as its gate has stopped, also when a program that was started meanwhile still has a copy of the lock file. Every program that is started
// has one for a moment.
func TestAFolderIsFreeWhenItsGateStops(t *testing.T) {
	r := newRig(t, startNode(t), "relayer")
	g, stop := r.open(nil)
	child := exec.Command("sleep", "60")
	child.ExtraFiles = []*os.File{g.lock}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	stop()
	r.open(nil)
}
