// Made by tools/lift from pkg/database/evidence_repair.go of github.com/certen/independant-validator: whole declarations, text unchanged. Do not edit.

package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
)

func recordCorrection(ctx context.Context, tx *sql.Tx, recordType, recordID, reason string, previous, corrected any, facts any, by string) (uuid.UUID, error) {
	prev, err := json.Marshal(previous)
	if err != nil {
		return uuid.Nil, err
	}
	next, err := json.Marshal(corrected)
	if err != nil {
		return uuid.Nil, err
	}
	evidence, err := json.Marshal(facts)
	if err != nil {
		return uuid.Nil, err
	}
	var id uuid.UUID
	err = tx.QueryRowContext(ctx, `
		INSERT INTO evidence_corrections (record_type, record_id, reason, previous, corrected, chain_evidence, corrected_by)
		VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6::jsonb, $7)
		RETURNING correction_id`,
		recordType, recordID, reason, string(prev), string(next), string(evidence), by).Scan(&id)
	if err != nil {
		return uuid.Nil, fmt.Errorf("record correction: %w", err)
	}
	return id, nil
}
