package main

import (
	"context"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
	"github.com/certen/proofs-service/pkg/outcome/authority"
)

// approvals reads who approved a payment: from the states that the savers of the config kept while they were new, else from the Accumulate nodes.
func approvals(c Config) func(context.Context, authority.Want, []authority.Head) ([]byte, error) {
	return func(ctx context.Context, want authority.Want, heads []authority.Head) ([]byte, error) {
		want.Kept = authority.Savers(c.ApproversFrom) // new for each capture: a saver that failed in this one is asked again in the next
		return authority.Capture(ctx, approverNodes(c.Accumulate, want.Account), want, heads)
	}
}

// approverNodes are the Accumulate nodes as who approved a payment of the account is read from them.
func approverNodes(nodes []accumulate.Node, account string) (out []authority.Node) {
	for _, n := range nodes {
		out = append(out, authority.Node{Name: n.Operator, Query: n.Query, Commit: func(ctx context.Context, height uint64) ([]byte, error) {
			partition, err := n.PartitionOf(ctx, account)
			if err != nil {
				return nil, err
			}
			return n.CommitAnswer(ctx, partition, height)
		}})
	}
	return out
}
