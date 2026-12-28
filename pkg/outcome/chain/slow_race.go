//go:build race

package chain

// slow is by how much longer a node may take for one answer when the race detector runs: a trace of 300 MB takes it a minute and more to read.
const slow = 4
