package server

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
	"github.com/certen/proofs-service/pkg/proofrequests"
)

// Identities knows which identities a user has proven to be theirs (identity.Service).
type Identities interface {
	Of(ctx context.Context, uid string) ([]string, error)
}

// Viewer gives of the kernel payments what the caller of the request may see: a service all, a signed-in user those of the identities that it has
// proven, and none when this service does not know identities. Every route reads through it, so that no route can forget to ask.
//
// A payment that the caller may not see is answered for exactly as one that there is not. So nothing else may answer in its place either: the shared table
// has rows of kernel payments that validators wrote, and those go through sharedRows, noSharedRow and asked.
type Viewer struct {
	KernelPayments
	Identities Identities // nil: not known here
	// Fails says when a request for a transaction that nobody knows fails, and with what words (proofrequests.Fulfiller). nil: this service ends no requests.
	Fails func(class database.RequestType, asked time.Time) (at time.Time, why string)
}

// viewer puts a source that is none behind one.
func viewer(p KernelPayments) *Viewer {
	if v, ok := p.(*Viewer); ok || p == nil {
		return v
	}
	return &Viewer{KernelPayments: p}
}

// owned says which of the payments that All gave belong to a user, who is named by an identity, an account, or the user id that proved identities. A
// signed-in user asks for itself only (canAccessUser), and All gave it nothing else.
func (v *Viewer) owned(ctx context.Context, user string) (func(lifecycle.Payment) bool, error) {
	if p, ok := PrincipalFrom(ctx); ok && p.Type == PrincipalUser {
		return func(lifecycle.Payment) bool { return p.UID == user }, nil
	}
	names := []string{user}
	if v.Identities != nil {
		proven, err := v.Identities.Of(ctx, user)
		if err != nil {
			return nil, err
		}
		names = append(names, proven...)
	}
	return func(p lifecycle.Payment) bool { return slices.ContainsFunc(names, p.Of) }, nil
}

// all says whether the caller may see every payment. Without a principal enforcement is off (canAccessUser).
func all(ctx context.Context) bool {
	p, ok := PrincipalFrom(ctx)
	return !ok || p.Type == PrincipalService
}

// noSharedRow says whether a row of the shared table, by its intent id, is not for the caller. A signed-in user gets its kernel payments from the worker,
// and never from there: a row that is left is of a payment that it may not see, or of one that nobody can say whose it is.
func noSharedRow(ctx context.Context, intentID string) bool {
	return strings.HasPrefix(intentID, lifecycle.IntentIDPrefix) && !all(ctx)
}

// sharedRows takes those rows out of a list.
func sharedRows(ctx context.Context, list []*database.IntentLifecycleEnriched) []*database.IntentLifecycleEnriched {
	return slices.DeleteFunc(list, func(x *database.IntentLifecycleEnriched) bool { return noSharedRow(ctx, x.IntentID) })
}

// asked is a proof request, as far as it says something of a payment.
type asked struct {
	tx     string // empty: it is for an account
	class  string
	at     time.Time
	proof  bool // it ended with a proof artifact, so it is for a legacy intent
	status string
	why    string
}

// told is what is said of a request in the place of what the row says. why is empty and at zero while it is pending.
type told struct {
	status string
	why    string
	at     time.Time
}

// tells gives what the caller hears of a request for a transaction of which it sees no kernel payment and no proof, whether there is none or it is another's.
// Where this service ends the requests, both are answered from the time of the request alone, and not from the row: the row of another's payment waits for
// its proof, or is completed. nil: the row itself. v may be nil: the payments are not known here.
func (v *Viewer) tells(ctx context.Context, r asked) (*told, error) {
	if all(ctx) || r.tx == "" || r.proof {
		return nil, nil
	}
	if v != nil {
		if p, err := v.Payment(ctx, r.tx); err != nil || p != nil {
			return nil, err
		}
		if v.Fails != nil {
			if at, why := v.Fails(database.RequestType(r.class), r.at); time.Now().After(at) {
				return &told{string(database.RequestStatusFailed), why, at}, nil
			}
			return &told{status: string(database.RequestStatusPending)}, nil
		}
	}
	// Who ends the requests here knows no kernel payment, so its rows say nothing of one. Those that an earlier program has ended may.
	if r.status == string(database.RequestStatusCompleted) {
		return &told{status: string(database.RequestStatusPending)}, nil
	}
	if why := proofrequests.AsUnknown(r.why); why != r.why {
		return &told{r.status, why, time.Time{}}, nil
	}
	return nil, nil
}

// may says which payments the caller may see.
func (v *Viewer) may(ctx context.Context) (func(lifecycle.Payment) bool, error) {
	if all(ctx) {
		return func(lifecycle.Payment) bool { return true }, nil
	}
	p, _ := PrincipalFrom(ctx)
	if p.Type != PrincipalUser || p.UID == "" || v.Identities == nil {
		return func(lifecycle.Payment) bool { return false }, nil
	}
	proven, err := v.Identities.Of(ctx, p.UID)
	if err != nil {
		return nil, err
	}
	// Only what was proven counts here: a user id that reads like an identity proves nothing.
	return func(p lifecycle.Payment) bool { return slices.ContainsFunc(proven, p.Of) }, nil
}

func (v *Viewer) All(ctx context.Context) ([]lifecycle.Payment, error) {
	may, err := v.may(ctx)
	if err != nil {
		return nil, err
	}
	list, err := v.KernelPayments.All(ctx)
	return slices.DeleteFunc(list, func(p lifecycle.Payment) bool { return !may(p) }), err
}

func (v *Viewer) Payment(ctx context.Context, tx string) (*lifecycle.Payment, error) {
	may, err := v.may(ctx) // first, so that a failure to know the caller is told also of a payment that there is not
	if err != nil {
		return nil, err
	}
	p, err := v.KernelPayments.Payment(ctx, tx)
	if err != nil || p == nil || !may(*p) {
		return nil, err
	}
	return p, nil
}

func (v *Viewer) Legs(ctx context.Context, tx string) ([]lifecycle.Leg, error) {
	p, err := v.Payment(ctx, tx)
	if err != nil || p == nil {
		return nil, err
	}
	return p.Legs, nil
}
