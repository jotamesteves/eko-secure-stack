package main

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// pgStore talks to Postgres with parameterized queries only.
// The connecting role (app_rw) can only SELECT and INSERT on notes.
type pgStore struct {
	pool *pgxpool.Pool
}

func newPGStore(ctx context.Context, dsn string) (*pgStore, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid database configuration") // do not echo the DSN: it holds the password
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &pgStore{pool: pool}, nil
}

func (s *pgStore) Close() { s.pool.Close() }

func (s *pgStore) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

func (s *pgStore) List(ctx context.Context, limit, offset int) ([]note, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id::text, title, body, created_at FROM notes ORDER BY created_at DESC LIMIT $1 OFFSET $2`,
		limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]note, 0, limit)
	for rows.Next() {
		var n note
		if err := rows.Scan(&n.ID, &n.Title, &n.Body, &n.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *pgStore) Get(ctx context.Context, id string) (note, error) {
	var n note
	err := s.pool.QueryRow(ctx,
		`SELECT id::text, title, body, created_at FROM notes WHERE id = $1::uuid`, id).
		Scan(&n.ID, &n.Title, &n.Body, &n.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return note{}, errNotFound
	}
	return n, err
}

func (s *pgStore) Create(ctx context.Context, title, body string) (note, error) {
	var n note
	err := s.pool.QueryRow(ctx,
		`INSERT INTO notes (title, body) VALUES ($1, $2) RETURNING id::text, title, body, created_at`,
		title, body).
		Scan(&n.ID, &n.Title, &n.Body, &n.CreatedAt)
	return n, err
}
