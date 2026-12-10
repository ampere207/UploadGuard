// Package audit appends to the hash-chained audit log (spec §8.13):
// hash = SHA256(prev_hash || canonical_json(event)). Appends are serialized with a
// transaction-scoped advisory lock so the chain never forks.
//
// Handles untrusted input: no (events are built by trusted components; callers must
// not put file content or full filenames in details).
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const lockID = 0x55474155 // "UGAU"

// Event is one audit entry. Details keys are sorted by encoding/json, which makes the
// JSON canonical for hashing.
type Event struct {
	TS      time.Time      `json:"ts"`
	Actor   string         `json:"actor"`
	Action  string         `json:"action"`
	Target  string         `json:"target"`
	Details map[string]any `json:"details"`
}

func chain(prev []byte, e Event) ([]byte, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(prev)
	h.Write(b)
	return h.Sum(nil), nil
}

// Append adds e to the log.
func Append(ctx context.Context, db *pgxpool.Pool, e Event) error {
	e.TS = e.TS.UTC().Truncate(time.Microsecond)
	if e.Details == nil {
		e.Details = map[string]any{}
	}
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockID); err != nil {
			return err
		}
		prev := make([]byte, 32)
		err := tx.QueryRow(ctx, `SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&prev)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		h, err := chain(prev, e)
		if err != nil {
			return err
		}
		details, _ := json.Marshal(e.Details)
		_, err = tx.Exec(ctx, `INSERT INTO audit_log (ts, actor, action, target, details, prev_hash, hash)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`, e.TS, e.Actor, e.Action, e.Target, details, prev, h)
		return err
	})
}

// Verify recomputes the whole chain and returns the id of the first broken row.
func Verify(ctx context.Context, db *pgxpool.Pool) (int64, error) {
	rows, err := db.Query(ctx, `SELECT id, ts, actor, action, coalesce(target,''), details, prev_hash, hash FROM audit_log ORDER BY id`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	prev := make([]byte, 32)
	for rows.Next() {
		var (
			id         int64
			e          Event
			details    []byte
			ph, stored []byte
		)
		if err := rows.Scan(&id, &e.TS, &e.Actor, &e.Action, &e.Target, &details, &ph, &stored); err != nil {
			return 0, err
		}
		e.TS = e.TS.UTC()
		if err := json.Unmarshal(details, &e.Details); err != nil {
			return id, err
		}
		h, err := chain(prev, e)
		if err != nil || string(ph) != string(prev) || string(h) != string(stored) {
			return id, fmt.Errorf("audit chain broken at id %d", id)
		}
		prev = stored
	}
	return 0, rows.Err()
}
