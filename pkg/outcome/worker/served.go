package worker

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/certen/proofs-service/pkg/outcome/release"
)

// What the list of who is served can be the trouble of (VR T-214). The first two are also the names under which a leg is held.
const (
	servedUnread        = "served_list_unread"
	notServed           = "verifier_not_served"
	servedSilent        = "served_list_silent"
	releaseDiffers      = "release_not_the_listed_one"
	configuredNotServed = "configured_not_served"
	entryVoid           = "served_entry_void"
)

// servedGrace: the gateway and the relayer read the list every five minutes, so for a while after a verifier has left it they still take a payment on in good faith. What has run then is written down.
const servedGrace = time.Hour

// listed holds a payment that ran through a verifier which no version of the list had while the leg was under way: from servedGrace before its time on Accumulate to the block that decided it.
// Where none had begun yet at some of that time, everything that is configured was served.
func (p *pass) listed(rel release.Release, adapter string, decided uint64) error {
	if p.w.Served == nil {
		return nil
	}
	list, _, err := p.w.Served.List()
	if len(list) == 0 {
		return held(servedUnread, "the served list has never been read: %v", err)
	}
	first := p.leg.Record.Time
	first -= min(first, uint64(servedGrace/time.Second))
	for _, v := range list.Between(first, decided) {
		if v == nil {
			return nil
		}
		for _, r := range rel.On(p.leg.ChainID) {
			if r.Adapter == adapter && v.Lists(strconv.FormatUint(p.leg.ChainID, 10), adapter, r.AdapterCodeHash) {
				return nil
			}
		}
	}
	if why, ok := p.w.Served.Accepts(p.leg.ChainID, p.leg.Kernel, p.leg.TxHash); ok {
		p.w.Log("the leg of %s on chain %d ran through %s, which was not on the served list. A person has accepted it: %s", p.leg.TxHash, p.leg.ChainID, adapter, why)
		return nil
	}
	return held(notServed, "the leg ran through %s, which no version of the served list has that was in force while it was under way. If it was right all the same, a person names it in servedList.accepted of the config (chainId %d, kernel %s, txHash %s, why) and starts the worker again",
		adapter, p.leg.ChainID, p.leg.Kernel, strings.TrimPrefix(p.leg.TxHash, "0x"))
}

// ReadServed reads what is new in the list and tells a person what does not fit: nothing was ever read, no answer for an hour, an entry that changes nothing, and what
// the releases have in force now and the list does not have.
func (w *Worker) ReadServed(ctx context.Context) {
	w.Served.Look(ctx)
	if ctx.Err() != nil {
		return
	}
	if err := w.servedTroubles(ctx); err != nil {
		w.Log("the troubles of the served list: %v", err)
	}
}

func (w *Worker) servedTroubles(ctx context.Context) error {
	var errs []error
	say := func(is bool, subject, kind, format string, args ...any) {
		if is {
			errs = append(errs, w.trouble(ctx, subject, kind, fmt.Sprintf(format, args...)))
		} else {
			errs = append(errs, w.Store.TroubleOver(ctx, subject))
		}
	}
	list, void, fail := w.Served.List()
	name := "the served list " + w.Served.Account
	if len(list) == 0 {
		if fail == nil {
			fail = errors.New("the account has no version in it")
		}
		w.Log("ALERT THE SERVED LIST OF %s HAS NEVER BEEN READ: NO LEG THAT RAN IS JUDGED UNTIL IT IS. %v", w.Served.Account, fail)
		return w.trouble(ctx, name, servedUnread, fail.Error())
	}
	if fail != nil {
		w.Log("ERROR the served list cannot be read, and the last one read stays in force: %v", fail)
		errs = append(errs, w.Store.TroubleOver(ctx, name, servedSilent))
		errs = append(errs, w.trouble(ctx, name, servedSilent, fail.Error()))
	} else {
		errs = append(errs, w.Store.TroubleOver(ctx, name))
	}
	now := w.now()
	for _, x := range void {
		say(now.Sub(time.Unix(x.Seen, 0)) < 7*24*time.Hour, "entry "+x.Tx+" of the served list", entryVoid, "%s", x.Why)
	}
	v, at := list.InForce(uint64(now.Unix())), uint64(now.Unix())
	differs, inForce := map[string]bool{}, map[string]bool{}
	for id := range w.Chains {
		rel := w.Releases.InForce(id, at)
		for _, r := range rel.On(id) {
			subject := fmt.Sprintf("verifier %s on chain %d", r.Adapter, id)
			inForce[subject] = true
			say(v != nil && !v.Lists(strconv.FormatUint(id, 10), r.Adapter, r.AdapterCodeHash), subject, configuredNotServed,
				"release %s has it, and the served list does not", rel.ID)
		}
		if v != nil {
			listed := v.Release(rel.ID)
			differs[rel.ID] = listed != "" && listed != strings.TrimPrefix(rel.SHA256, "0x")
		}
	}
	for id, is := range differs {
		inForce["release "+id] = true
		say(is, "release "+id, releaseDiffers, "the served list has a release of this name with another hash, and this worker judges by its own file")
	}
	// What was told of a release that is no longer in force is over.
	told, err := w.Store.Troubles(ctx)
	errs = append(errs, err)
	for _, x := range told {
		if (x.Kind == configuredNotServed || x.Kind == releaseDiffers) && !inForce[x.Subject] {
			errs = append(errs, w.Store.TroubleOver(ctx, x.Subject))
		}
	}
	return errors.Join(errs...)
}
