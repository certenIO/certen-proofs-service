package server

import (
	"context"
	"slices"
	"strings"

	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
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
	tx        string // empty: it is for an account
	proof     bool   // it ended with a proof artifact, so it is for a legacy intent
	completed bool
}

// hides says whether a proof request is for a kernel payment that the caller may not see. One that is completed without a proof artifact is for a kernel
// payment, also when the worker does not have that now. v may be nil: the payments are not known here.
func (v *Viewer) hides(ctx context.Context, r asked) (bool, error) {
	if all(ctx) || r.tx == "" || r.proof {
		return false, nil
	}
	if v == nil {
		return r.completed, nil
	}
	may, err := v.may(ctx)
	if err != nil {
		return false, err
	}
	p, err := v.KernelPayments.Payment(ctx, r.tx)
	if err != nil {
		return false, err
	}
	if p == nil {
		return r.completed, nil
	}
	return !may(*p), nil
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
