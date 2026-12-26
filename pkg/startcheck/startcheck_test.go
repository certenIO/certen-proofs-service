package startcheck

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

var quick = Patience{For: 200 * time.Millisecond, One: 50 * time.Millisecond, Pause: time.Millisecond}

// after answers with err until it was asked n times, and then with is.
func after(n int, err, is error) func(context.Context) error {
	return func(context.Context) error {
		if n--; n >= 0 {
			return err
		}
		return is
	}
}

func TestAsk(t *testing.T) {
	away := errors.New("no route")
	var said []string
	say := func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	silent, err := Ask(context.Background(), []Check{
		{"RIGHT", after(0, nil, nil)}, {"LATE", after(3, away, nil)}, {"AWAY", after(1<<30, away, nil)},
		{"HANGS", func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }}}, quick, say)
	if err != nil || len(silent) != 2 || silent[0].Setting != "AWAY" || silent[1].Setting != "HANGS" {
		t.Fatal(silent, err)
	}
	if len(said) != 2 || !strings.Contains(said[0], "AWAY cannot be checked now, and is asked again: no route") {
		t.Errorf("%q", said)
	}
	_, err = Ask(context.Background(), []Check{{"ONE", after(2, away, Wrong("it is %d", 1))}, {"TWO", after(0, nil, fmt.Errorf("at a: %w", Wrong("no")))}, {"AWAY", after(1<<30, away, nil)}}, quick, say)
	if err == nil || err.Error() != "refusing to start: ONE: it is 1; TWO: at a: no" {
		t.Error(err)
	}
}

func TestLater(t *testing.T) {
	away := errors.New("no route")
	say := func(string, ...any) {}
	if err := Later(context.Background(), []Check{{"A", after(3, away, nil)}, {"B", after(1, away, nil)}}, quick, time.Millisecond, say); err != nil {
		t.Error(err)
	}
	if err := Later(context.Background(), []Check{{"A", after(1<<30, away, nil)}, {"B", after(2, away, Wrong("another"))}}, quick, time.Millisecond, say); err == nil || err.Error() != "refusing to go on: B: another" {
		t.Error(err)
	}
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if err := Later(ctx, []Check{{"A", after(1<<30, away, nil)}}, quick, time.Millisecond, say); err != nil {
		t.Error("the end of the service is no wrong answer:", err)
	}
}
