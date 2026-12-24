package lifecycle

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/lib/pq"

	"github.com/certen/proofs-service/pkg/outcome/accumulate"
)

// Reader reads the outcome worker's database, with a login that may read kernel_leg_outcomes and needs nothing else.
type Reader struct {
	DB *sql.DB

	mu    sync.Mutex
	known map[string]signed
}

// signed is what the transaction itself says. It is kept, because it is large to read; a record that more nodes gave takes its place.
type signed struct {
	operators int
	principal string
	at        time.Time
	chains    []string
}

var bareHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Legs are all legs of a kernel payment in their order, or none when the worker has none of the transaction, whose bare hash is given.
func (r *Reader) Legs(ctx context.Context, hash string) ([]Leg, error) {
	p, err := r.Payment(ctx, hash)
	if err != nil || p == nil {
		return nil, err
	}
	return p.Legs, nil
}

// Payment is the payment of that hash, or nil when the worker has none.
func (r *Reader) Payment(ctx context.Context, hash string) (*Payment, error) {
	if !bareHash.MatchString(hash) {
		return nil, nil
	}
	list, err := r.read(ctx, []string{"0x" + hash})
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// All are the worker's payments, the newest on Accumulate first.
func (r *Reader) All(ctx context.Context) ([]Payment, error) { return r.read(ctx, nil) }

type row struct {
	tx             string
	operators      int
	found, updated time.Time
	leg            Leg
}

// read takes the rows in one statement, so that a payment of several legs is read at one moment. only is nil for all.
func (r *Reader) read(ctx context.Context, only []string) ([]Payment, error) {
	// entry_tx came with the writer. On a database that does not have the column yet, the name means that of none, and is NULL.
	rows, err := r.DB.QueryContext(ctx, `SELECT tx_hash, leg_index, chain_id::text, kernel, COALESCE(phase, 'waiting'), COALESCE(hold_reason, ''), COALESCE(status, ''), COALESCE(reason, ''),
			COALESCE(evm_tx, ''), COALESCE((SELECT entry_tx FROM (SELECT o.*) i), ''), COALESCE(evidence_sha256, ''), COALESCE(file_sha256, ''), final, accumulate_operators, created_at, updated_at
		FROM kernel_leg_outcomes o CROSS JOIN (SELECT NULL::text AS entry_tx) none WHERE $1::text[] IS NULL OR tx_hash = ANY($1::text[]) ORDER BY tx_hash, leg_index`, pq.Array(only))
	if err != nil {
		return nil, fmt.Errorf("the outcome worker's database: %w", err)
	}
	defer rows.Close()
	var all []row
	for rows.Next() {
		var x row
		l := &x.leg
		if err := rows.Scan(&x.tx, &l.LegIndex, &l.ChainID, &l.Kernel, &l.Phase, &l.HoldReason, &l.Status, &l.Reason, &l.EVMTx, &l.WriteBackTx, &l.CoreSHA256, &l.FileSHA256, &l.Final,
			&x.operators, &x.found, &x.updated); err != nil {
			return nil, fmt.Errorf("the outcome worker's database: %w", err)
		}
		if !l.Proven() {
			l.CoreSHA256, l.FileSHA256 = "", ""
		}
		all = append(all, x)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("the outcome worker's database: %w", err)
	}
	says, err := r.signed(ctx, all)
	if err != nil {
		return nil, err
	}
	var out []Payment
	for _, x := range all {
		hash := x.tx[2:]
		if len(out) == 0 || out[len(out)-1].TxHash != hash {
			s := says[x.tx]
			p := Payment{TxHash: hash, Principal: s.principal, At: s.at, Found: x.found, Updated: x.updated}
			for i, c := range s.chains {
				p.Legs = append(p.Legs, Leg{LegIndex: i, ChainID: c})
			}
			out = append(out, p)
		}
		p := &out[len(out)-1]
		if x.leg.LegIndex >= len(p.Legs) || p.Legs[x.leg.LegIndex].ChainID != x.leg.ChainID {
			return nil, fmt.Errorf("leg %d of %s is not one of the signed transaction", x.leg.LegIndex, hash)
		}
		p.Legs[x.leg.LegIndex] = x.leg
		if x.found.Before(p.Found) {
			p.Found = x.found
		}
		if x.updated.After(p.Updated) {
			p.Updated = x.updated
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out, nil
}

// atOnce is how many transactions are read and opened together.
const atOnce = 200

// signed gives what the transactions of the rows say, and reads those that are new. How many legs there are is read from the signed transaction, so one
// that the worker does not serve stands there as well.
func (r *Reader) signed(ctx context.Context, all []row) (map[string]signed, error) {
	out, missing := map[string]signed{}, []string{}
	r.mu.Lock()
	for _, x := range all {
		if s, ok := r.known[x.tx]; ok && s.operators >= x.operators {
			out[x.tx] = s
		} else if _, asked := out[x.tx]; !asked {
			out[x.tx] = signed{}
			missing = append(missing, x.tx)
		}
	}
	r.mu.Unlock()
	for len(missing) > 0 {
		some := missing[:min(atOnce, len(missing))]
		missing = missing[len(some):]
		if err := r.open(ctx, some, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (r *Reader) open(ctx context.Context, some []string, out map[string]signed) error {
	rows, err := r.DB.QueryContext(ctx, `SELECT DISTINCT ON (tx_hash) tx_hash, accumulate_operators, accumulate_record FROM kernel_leg_outcomes
		WHERE tx_hash = ANY($1::text[]) ORDER BY tx_hash, accumulate_operators DESC`, pq.Array(some))
	if err != nil {
		return fmt.Errorf("the outcome worker's database: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var tx string
		var raw []byte
		var s signed
		if err := rows.Scan(&tx, &s.operators, &raw); err != nil {
			return fmt.Errorf("the outcome worker's database: %w", err)
		}
		var record accumulate.Record
		if err := json.Unmarshal(raw, &record); err != nil {
			return fmt.Errorf("the record of %s: %w", tx, err)
		}
		in, err := accumulate.Open(record.Transaction)
		if err != nil {
			return fmt.Errorf("the record of %s: %w", tx, err)
		}
		if fmt.Sprintf("0x%x", in.TxHash) != tx {
			return fmt.Errorf("the record of %s holds another transaction", tx)
		}
		s.principal, s.at = in.Principal, time.Unix(int64(record.Time), 0).UTC()
		for _, g := range in.Legs {
			s.chains = append(s.chains, g.ChainID.String())
		}
		out[tx] = s
		r.mu.Lock()
		if r.known == nil {
			r.known = map[string]signed{}
		}
		r.known[tx] = s
		r.mu.Unlock()
	}
	return rows.Err()
}
