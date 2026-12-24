package server

import (
	"context"
	"slices"

	"github.com/certen/proofs-service/pkg/outcome/lifecycle"
)

// Identities knows which identities a user has proven to be theirs (identity.Service).
type Identities interface {
	Of(ctx context.Context, uid string) ([]string, error)
}

// Viewer gives of the kernel payments what the caller of the request may see: a service all, a signed-in user those of the identities that it has
// proven, and none when this service does not know identities. Every route reads through it, so that no route can forget to ask.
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

// may says which payments the caller may see.
func (v *Viewer) may(ctx context.Context) (func(lifecycle.Payment) bool, error) {
	p, ok := PrincipalFrom(ctx)
	if !ok || p.Type == PrincipalService {
		return func(lifecycle.Payment) bool { return true }, nil // without a principal enforcement is off (canAccessUser)
	}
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
	all, err := v.KernelPayments.All(ctx)
	return slices.DeleteFunc(all, func(p lifecycle.Payment) bool { return !may(p) }), err
}

func (v *Viewer) Payment(ctx context.Context, tx string) (*lifecycle.Payment, error) {
	p, err := v.KernelPayments.Payment(ctx, tx)
	if err != nil || p == nil {
		return nil, err
	}
	may, err := v.may(ctx)
	if err != nil || !may(*p) {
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
