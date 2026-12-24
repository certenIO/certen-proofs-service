// Package verify runs the published verifier of zkev/1 (certen-verify of @certen.io/verify), which is not our code, as a process of its own.
package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/evidence"
)

// Program is certen-verify and what it is run with.
type Program struct {
	Node     string // the program that runs it; "": File runs by itself
	File     string
	Hash     string // of File, as it was when the worker started: another file is another verifier, and refused
	Releases string // the release list, as a file
	Timeout  time.Duration
	Apart    bool // start it without a network, where Apart says that this can be done
}

const (
	most      = 1 << 20                     // bytes of an answer
	memory    = "--max-old-space-size=1024" // MiB, by node
	mostNamed = 256                         // blocks
)

var blockHash = regexp.MustCompile(`^0x[0-9a-f]{64}$`)

// Verify gives the program's answer about the bytes of a file. It asks twice: once to learn which blocks the evidence rests on, and once with those
// named, for that these are final is what the worker's own two providers have said, and no file can show it. An error is a crash, a timeout, or an exit
// code that does not fit the verdict.
func (p Program) Verify(ctx context.Context, file []byte) ([]byte, error) {
	program, err := os.ReadFile(p.File)
	if err != nil {
		return nil, err
	}
	if evidence.Hash(program) != p.Hash {
		return nil, errors.New("the verifier's program is not the one that this worker started with")
	}
	dir, err := os.MkdirTemp("", "certen-verify-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	name := filepath.Join(dir, "evidence.json")
	if err := os.WriteFile(name, file, 0o600); err != nil {
		return nil, err
	}
	first, err := p.run(ctx, dir, name)
	if err != nil {
		return nil, err
	}
	var a struct {
		Core struct{ Leg struct{ ChainID string } }
	}
	if err := json.Unmarshal(file, &a); err != nil {
		return nil, err
	}
	chain, err := strconv.ParseUint(a.Core.Leg.ChainID, 10, 64)
	if err != nil {
		return nil, err
	}
	if len(first.Blocks) > mostNamed {
		return nil, fmt.Errorf("the verifier asks for %d blocks", len(first.Blocks))
	}
	var named []string
	for _, b := range first.Blocks {
		if !blockHash.MatchString(b.Hash) {
			return nil, errors.New("the verifier asks for a block without a hash")
		}
		named = append(named, "--trusted-block", fmt.Sprintf("%d:%s", chain, b.Hash))
	}
	if len(named) == 0 {
		return first.raw, nil
	}
	second, err := p.run(ctx, dir, name, named...)
	return second.raw, err
}

type answer struct {
	Verdict string
	Blocks  []struct{ Hash string }
	Outcome *struct{ Authorization string }
	raw     []byte
}

func (p Program) run(ctx context.Context, dir, file string, more ...string) (answer, error) {
	ctx, stop := context.WithTimeout(ctx, p.Timeout)
	defer stop()
	args := append([]string{file, "--json", "--release-list", p.Releases}, more...)
	program := p.File
	if p.Node != "" {
		program, args = p.Node, append([]string{memory, p.File}, args...)
	}
	c := exec.CommandContext(ctx, program, args...)
	c.Env = []string{"PATH=" + os.Getenv("PATH"), "SYSTEMROOT=" + os.Getenv("SYSTEMROOT")} // no secret of the worker reaches it
	c.Dir, c.WaitDelay = dir, 5*time.Second
	if p.Apart {
		c.SysProcAttr = apart()
	}
	var out, bad limited
	c.Stdout, c.Stderr = &out, &bad
	err := c.Run()
	if ctx.Err() != nil {
		return answer{}, fmt.Errorf("the verifier gave no answer in %s: %w", p.Timeout, ctx.Err())
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return answer{}, err
	}
	if out.over {
		return answer{}, errors.New("the verifier's answer has no end")
	}
	a := answer{raw: bytes.TrimSpace(out.b.Bytes())}
	if err := json.Unmarshal(a.raw, &a); err != nil {
		return answer{}, fmt.Errorf("the verifier ended with %d and said no JSON: %.300s", c.ProcessState.ExitCode(), bad.b.String())
	}
	code := c.ProcessState.ExitCode()
	proven := a.Outcome != nil && a.Outcome.Authorization == "proven_on_chain"
	unproven := a.Outcome != nil && (a.Outcome.Authorization == "not_proven_on_chain" || a.Outcome.Authorization == "verifier_not_in_release")
	// 4: the outcome holds, but nobody showed that the intent was signed. The entry says just that, in its authorization (lead's decision 1).
	if fits := a.Verdict == "verified" && (code == 0 && proven || code == 4 && unproven) || a.Verdict == "refused" && code == 1 || a.Verdict == "unverifiable" && code == 2; !fits {
		return answer{}, fmt.Errorf("the verifier says %.20q and ends with %d", a.Verdict, code)
	}
	return a, nil
}

// limited keeps so much of an output and no more.
type limited struct {
	b    bytes.Buffer
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > most {
		l.over = true
		return len(p), nil
	}
	return l.b.Write(p)
}
