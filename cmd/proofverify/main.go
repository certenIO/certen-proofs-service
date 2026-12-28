// Command proofverify checks a zkev/1 evidence file without any network, or runs the vectors of the format.
//
//	proofverify FILE [--trusted-block CHAIN:HASH]... [--payment HASH] [--require WORD]... [--expect-slot ACCOUNT:SLOT:VALUE]...
//	            [--segment FILE]... [--release-list FILE] [--json]
//	proofverify --vectors FOLDER --out FILE
//
// Exit codes (ZKEV1.md 8): 0 verified and proven, 1 refused, 2 unverifiable, 3 no answer, 4 verified and not proven,
// 5 verified and a storage slot is not as expected.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"github.com/certen/proofs-service/pkg/zkev"
)

// maxInput is one byte more than the largest file that has an answer other than too_large.
const maxInput = 64<<20 + 1

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

// An option that is given empty is an error: a script whose variable is not set must not lose the check that it asks for.
var (
	errEmpty = errors.New("the value is empty")
	errTwice = errors.New("it is given twice")
)

// list is an option that may come again.
type list []string

func (l *list) String() string { return strings.Join(*l, ",") }

func (l *list) Set(s string) error {
	if s == "" {
		return errEmpty
	}
	*l = append(*l, s)
	return nil
}

// once is an option that comes once at most. The empty text: it was not given.
type once string

func (o *once) String() string { return string(*o) }

func (o *once) Set(s string) error {
	switch {
	case s == "":
		return errEmpty
	case *o != "":
		return errTwice
	}
	*o = once(s)
	return nil
}

const usage = `proofverify FILE [options]                checks one evidence file (- for the standard input), without any network
proofverify --vectors FOLDER --out FILE   runs the vectors of the format

Exit codes: 0 verified and proven, 1 refused, 2 unverifiable, 3 no answer (wrong use, no such file, or a fault in this program),
4 the outcome is verified and nobody showed that the intent was signed, 5 a storage slot of --expect-slot is not as expected.
An answer always has text on the standard output. An exit without any, whatever its code, is no answer: a program that runs out of
memory ends with 2. A file has at most 64 MiB. Give this program 1 GB of memory.

`

// maxMemory is where the garbage collector begins to work harder. The most that a file can hold in memory is below it.
const maxMemory = 800 << 20

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	defer func() {
		if p := recover(); p != nil {
			fmt.Fprintf(stderr, "no answer: a fault in this program: %v\n%s", p, debug.Stack())
			code = zkev.ExitNoAnswer
		}
	}()
	debug.SetMemoryLimit(maxMemory)
	code, err := command(args, stdin, stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "no answer:", err)
		return zkev.ExitNoAnswer
	}
	return code
}

func command(args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	var blocks, require, slots, segments list
	flags := flag.NewFlagSet("proofverify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { fmt.Fprint(stderr, usage); flags.PrintDefaults() }
	var payment, releases, vectors, out once
	flags.Var(&blocks, "trusted-block", "`CHAIN:HASH` of a block that you know to be on its chain (again for more)")
	flags.Var(&require, "require", "proven, finality:2, finality:3 or authority (again for more)")
	flags.Var(&slots, "expect-slot", "`ACCOUNT:SLOT:VALUE` that you expect after the block (again for more)")
	flags.Var(&segments, "segment", "a segment `FILE` (again for more)")
	flags.Var(&payment, "payment", "the `HASH` of the Accumulate transaction that the file must be about")
	flags.Var(&releases, "release-list", "a release list `FILE` in the stead of the one built in")
	asJSON := flags.Bool("json", false, "print the answer object as one line of JSON")
	flags.Var(&vectors, "vectors", "run the vectors of this `FOLDER`")
	flags.Var(&out, "out", "the `FILE` for the results of the vectors, one line of JSON each")

	var files []string
	for rest := args; ; {
		if err := flags.Parse(rest); err != nil {
			return 0, err
		}
		if flags.NArg() == 0 {
			break
		}
		files = append(files, flags.Arg(0))
		rest = flags.Args()[1:]
	}
	if vectors != "" || out != "" {
		others := 0
		flags.Visit(func(f *flag.Flag) {
			if f.Name != "vectors" && f.Name != "out" {
				others++
			}
		})
		if vectors == "" || out == "" || len(files) > 0 || others > 0 {
			return 0, errors.New("the vectors need --vectors FOLDER and --out FILE, no file and no other option")
		}
		return runVectors(string(vectors), string(out), stdout)
	}
	if len(files) != 1 {
		return 0, errors.New("one evidence file is needed (- for the standard input)")
	}
	o := zkev.Options{Require: require}
	for _, b := range blocks {
		chain, hash, ok := strings.Cut(b, ":")
		if !ok {
			return 0, fmt.Errorf("--trusted-block is CHAIN:HASH, not %q", b)
		}
		o.TrustedBlocks = append(o.TrustedBlocks, zkev.TrustedBlock{ChainID: chain, Hash: hash})
	}
	for _, s := range slots {
		parts := strings.Split(s, ":")
		if len(parts) != 3 {
			return 0, fmt.Errorf("--expect-slot is ACCOUNT:SLOT:VALUE, not %q", s)
		}
		o.ExpectedState = append(o.ExpectedState, zkev.ExpectedSlot{Account: parts[0], Slot: parts[1], Value: parts[2]})
	}
	for _, name := range segments {
		data, err := read(name, stdin)
		if err != nil {
			return 0, err
		}
		o.Segments = append(o.Segments, zkev.Segment{Data: data})
	}
	if releases != "" {
		data, err := read(string(releases), stdin)
		if err != nil {
			return 0, err
		}
		if o.ReleaseList, err = zkev.ParseReleaseList(data); err != nil {
			return 0, err
		}
	}
	if payment != "" && !zkev.IsHash(string(payment)) {
		return 0, fmt.Errorf("--payment is a hash of 32 bytes, not %q", payment)
	}
	data, err := read(files[0], stdin)
	if err != nil {
		return 0, err
	}
	answer, err := zkev.Verify(data, o)
	if err != nil {
		return 0, err
	}
	if payment != "" && answer.ActionKey != nil && !strings.EqualFold(answer.ActionKey.TxHash, string(payment)) {
		return 0, fmt.Errorf("the file is about another payment, %s", answer.ActionKey.TxHash)
	}
	text := answer.Text()
	if *asJSON {
		text = string(answer.JSON()) + "\n"
	}
	if _, err := io.WriteString(stdout, text); err != nil {
		return 0, err
	}
	return answer.ExitCode(), nil
}

func read(name string, stdin io.Reader) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(io.LimitReader(stdin, maxInput))
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxInput))
}

func runVectors(folder, out string, stdout io.Writer) (int, error) {
	f, err := os.Create(out)
	if err != nil {
		return 0, err
	}
	w := bufio.NewWriter(f)
	results, err := zkev.RunVectors(os.DirFS(folder), w)
	if err := errors.Join(err, w.Flush(), f.Close()); err != nil {
		return 0, err
	}
	agree := 0
	for _, r := range results {
		if r.Agrees() {
			agree++
			continue
		}
		fmt.Fprintf(stdout, "%s: %s\n", r.Name, r.Difference())
	}
	fmt.Fprintf(stdout, "%d vectors, %d with the expected verdict and reason, %d with another\n", len(results), agree, len(results)-agree)
	if agree != len(results) {
		return zkev.ExitRefused, nil
	}
	return 0, nil
}
