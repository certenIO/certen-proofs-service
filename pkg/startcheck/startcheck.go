// Package startcheck holds what a service is set up with against what is really there, before the service begins (VR C14-A11): the chain behind an address, the
// Accumulate network behind a node, a file, a database, a key.
//
// Three answers are told apart. Right: nothing is said. Wrong: the service does not start, and the setting is named. No answer: it is asked again for a bounded time,
// and never taken for wrong; the service starts, the question stays open, and a wrong answer that comes later ends the service (Later).
package startcheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

// wrong is an answer that shows another thing than the setting is for. It must hold no secret: it is written to the log.
type wrong struct{ text string }

func (w wrong) Error() string { return w.text }

// Wrong makes one.
func Wrong(format string, args ...any) error { return wrong{fmt.Sprintf(format, args...)} }

// IsWrong tells it from no answer.
func IsWrong(err error) bool { return errors.As(err, new(wrong)) }

// Check is one question. Setting is the name under which an operator finds what is asked about.
type Check struct {
	Setting string
	Ask     func(context.Context) error // nil: right. Wrong: wrong. Any other error: no answer
}

// Patience is how long the questions are asked, how long one of them may take, and the time between two.
type Patience struct{ For, One, Pause time.Duration }

// Usual is the patience of a start.
var Usual = Patience{For: 20 * time.Second, One: 8 * time.Second, Pause: 2 * time.Second}

func (c Check) once(ctx context.Context, most time.Duration) error {
	ctx, stop := context.WithTimeout(ctx, most)
	defer stop()
	return c.Ask(ctx)
}

// Ask puts all questions at once. err names every setting that is wrong; silent are those that got no answer, for Later.
func Ask(ctx context.Context, all []Check, p Patience, say func(string, ...any)) (silent []Check, err error) {
	ctx, stop := context.WithTimeout(ctx, p.For)
	defer stop()
	last, group := make([]error, len(all)), sync.WaitGroup{}
	for i, c := range all {
		group.Go(func() {
			for {
				is := c.once(ctx, p.One)
				if is == nil || IsWrong(is) || ctx.Err() == nil || last[i] == nil { // the end of the time says less than the answer before it
					last[i] = is
				}
				if IsWrong(is) {
					time.AfterFunc(time.Second, stop) // long enough for the other wrong ones; there is no start to wait for
				}
				if is == nil || IsWrong(is) {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(p.Pause):
				}
			}
		})
	}
	group.Wait()
	var bad []string
	for i, c := range all {
		if IsWrong(last[i]) {
			bad = append(bad, c.Setting+": "+last[i].Error())
		}
	}
	if bad != nil {
		return nil, errors.New("refusing to start: " + strings.Join(bad, "; "))
	}
	for i, c := range all {
		if last[i] != nil {
			say("START: %s cannot be checked now, and is asked again: %v", c.Setting, last[i])
			silent = append(silent, c)
		}
	}
	return silent, nil
}

// What Table found, as the exit code of the program that ran it.
const (
	AllRight   = 0
	SomeWrong  = 1 // the service would not start
	SomeSilent = 2 // it would start, and ask again
)

// Exit is an end of the program with a code of its own, for which everything is said already.
type Exit int

func (e Exit) Error() string { return fmt.Sprintf("exit code %d", int(e)) }

// Table asks each question once, prints one line for each, and starts nothing: for the deploy, before the service is replaced.
func Table(ctx context.Context, all []Check, p Patience, out io.Writer) int {
	is, group := make([]error, len(all)), sync.WaitGroup{}
	for i, c := range all {
		group.Go(func() { is[i] = c.once(ctx, p.One) })
	}
	group.Wait()
	code := AllRight
	for i, c := range all {
		switch {
		case is[i] == nil:
			fmt.Fprintf(out, "right      %s\n", c.Setting)
		case IsWrong(is[i]):
			code = SomeWrong
			fmt.Fprintf(out, "WRONG      %s: %s\n", c.Setting, line(is[i]))
		default:
			if code == AllRight {
				code = SomeSilent
			}
			fmt.Fprintf(out, "NO ANSWER  %s: %s\n", c.Setting, line(is[i]))
		}
	}
	return code
}

// line is an error on one line, and each part once: a question to several nodes joins what each of them said.
func line(err error) string {
	var parts []string
	for _, p := range strings.Split(err.Error(), "\n") {
		if !slices.Contains(parts, p) {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, "; ")
}

// Later asks on, until each question has its answer or ctx ends. It returns the first one that is wrong.
func Later(ctx context.Context, open []Check, p Patience, every time.Duration, say func(string, ...any)) error {
	for len(open) > 0 {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(every):
		}
		var still []Check
		for _, c := range open {
			switch err := c.once(ctx, p.One); {
			case err == nil:
				say("START: %s is checked now, and right", c.Setting)
			case IsWrong(err):
				return errors.New("refusing to go on: " + c.Setting + ": " + err.Error())
			default:
				still = append(still, c)
			}
		}
		open = still
	}
	return nil
}
