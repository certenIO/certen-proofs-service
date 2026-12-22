// Copyright 2025 Certen Protocol
//
// Database Client for Certen Proof Artifact Storage
// Provides connection pooling and health checks. The schema is owned by the validator's shared
// catalog (certen-validator db/migrations); this service only verifies it.

package database

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"time"

	_ "github.com/lib/pq" // PostgreSQL driver

	"github.com/certen/proofs-service/pkg/config"
)

// Client represents a database client with connection pooling and automatic reconnection
type Client struct {
	db       *sql.DB
	config   *config.Config
	logger   *log.Logger
	stopCh   chan struct{}
}

// ClientOption is a functional option for configuring the client
type ClientOption func(*Client)

// WithLogger sets a custom logger for the client
func WithLogger(logger *log.Logger) ClientOption {
	return func(c *Client) {
		c.logger = logger
	}
}

// NewClient creates a new database client with connection pooling
func NewClient(cfg *config.Config, opts ...ClientOption) (*Client, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config cannot be nil")
	}
	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("database URL cannot be empty")
	}

	client := &Client{
		config: cfg,
		logger: log.New(log.Writer(), "[Database] ", log.LstdFlags),
	}

	// Apply options
	for _, opt := range opts {
		opt(client)
	}

	// Open database connection
	db, err := sql.Open("postgres", cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Configure connection pool with aggressive recycling to survive DB restarts
	db.SetMaxOpenConns(cfg.DatabaseMaxConns)
	db.SetMaxIdleConns(cfg.DatabaseMinConns)
	// Cap idle time and lifetime to ensure stale connections are recycled quickly
	idleTime := time.Duration(cfg.DatabaseMaxIdleTime) * time.Second
	if idleTime > 60*time.Second {
		idleTime = 60 * time.Second // Max 1 minute idle
	}
	lifetime := time.Duration(cfg.DatabaseMaxLifetime) * time.Second
	if lifetime > 5*time.Minute {
		lifetime = 5 * time.Minute // Max 5 minute lifetime
	}
	db.SetConnMaxIdleTime(idleTime)
	db.SetConnMaxLifetime(lifetime)

	client.db = db

	// Verify connection
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	client.logger.Printf("Connected to database (max_conns=%d, min_conns=%d, max_lifetime=%s, max_idle=%s)",
		cfg.DatabaseMaxConns, cfg.DatabaseMinConns, lifetime, idleTime)

	// Start background health monitor that detects and recovers from connection loss
	client.stopCh = make(chan struct{})
	go client.connectionHealthMonitor()

	return client, nil
}

// connectionHealthMonitor periodically pings the DB and forces pool reset on failure.
// This ensures the service recovers automatically when postgres restarts.
func (c *Client) connectionHealthMonitor() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	consecutiveFailures := 0

	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := c.db.PingContext(ctx)
			cancel()

			if err != nil {
				consecutiveFailures++
				c.logger.Printf("⚠️ [DB-HEALTH] Ping failed (%d consecutive): %v", consecutiveFailures, err)

				if consecutiveFailures >= 2 {
					// Force close all idle connections to purge stale ones
					c.logger.Printf("🔄 [DB-HEALTH] Forcing connection pool reset after %d failures", consecutiveFailures)
					c.db.SetMaxIdleConns(0)
					time.Sleep(100 * time.Millisecond)
					c.db.SetMaxIdleConns(c.config.DatabaseMinConns)
				}
			} else {
				if consecutiveFailures > 0 {
					c.logger.Printf("✅ [DB-HEALTH] Connection recovered after %d failures", consecutiveFailures)
				}
				consecutiveFailures = 0
			}
		}
	}
}

// DB returns the underlying *sql.DB for direct access
func (c *Client) DB() *sql.DB {
	return c.db
}

// NewClientFromDB wraps an open database handle, for tests and tools that manage their own connection.
func NewClientFromDB(db *sql.DB) *Client {
	return &Client{
		db:     db,
		logger: log.New(log.Writer(), "[Database] ", log.LstdFlags),
	}
}

// RequiredSchema is the shared catalog this service's SQL was proven against: each version with the exact
// SHA-256 of its file in lift/db/migrations, the catalog this repository owns (certen-validator holds a checked copy). The schema-prepare test prepares every statement
// in this service against a database migrated to exactly this point, so raise it only together with a
// green run of that test against the newer catalog.
var RequiredSchema = []SchemaVersion{
	{"00000", "dacf9261f48333444c3657532a575ae02ed583fe57f516aef7af3e26cd7c6a14"},
	{"00001", "ed6ddda58c77649769ecff8ca5bbc555ab36e93118106339155b48c1443028c6"},
	{"00002", "866449e035d3abb02d988dcfccbebc9d5f78f70f4e959772fe3721306d15b84f"},
	{"00003", "a503d870c7cdb51b41842a6411b41571946c26d62b193577a884968861787f42"},
	{"00004", "9390982904822660f722ed9d92559f2aa16d65c5c08f69296d602922b60b075d"},
	{"00005", "9c1db5f90d9db35b7193b53acd2a439f70557b37aa503ae5e40a8a52a7d5f37e"},
	{"00006", "272898b7365cc3164882877526669a2f9e4507178c6f522a5e23e216ae3bc5bf"},
	{"00007", "9fa7551b0173f6a20ede031c5b6bbf6fdd4ac0c5bacc9b86882874f032791de2"},
	{"00008", "5e46535de7cb1c5be2c201cdbed03edd0876dee6f082b5ae19af3965139e057e"},
	{"00009", "4cd5bc35183e4b5b93642fea2ee5f2a672e393620dcdeae3b4c99c6129edeec1"},
	{"00010", "5b519f1c5ef92e99939a444e74d81d2346d63a9b682c977a630dba2f04656b82"},
	{"00011", "c3ee3fee5ccfa70c48b8f2b08e366c14115c5aadb079d09c87fa7330b4611eca"},
	{"00012", "d36f9f1c4f342d413157e9dcbc90f2f815dffc7393a73a6c20b7706fbf6d57ec"},
	{"00013", "38d31ffa49dec830d79272c9a38962539ecdb00314581c4b32011901a78dd2d1"},
	{"00014", "490c05b0486492537eb72308599cf390cca561c0a65da4924625fdf292058e2f"},
	// 00026 is the proof v2 portable document and its spine (GetPortableV2); 00027 and 00028 are the staged finality addenda and
	// the builder's status (ListFinalityAddenda, ListFinalityStatus, the finality member of the document and GET .../finality).
	// 00015-00025 are not pinned here. A database that lacks any of these three, or carries another file under its version, makes
	// the service refuse to start: without them every GET /v2 would answer 500 on the first request instead.
	{"00026", "3c8aab92e4d5bede91b245121f18e7f29459f987e816237d1ce4c0b0357324f8"},
	{"00027", "33111ed2735c8af9581bf4502f422935c1131589f47a9e31b8b874301cfe7d63"},
	{"00028", "759cfbda9571a7a1063a4034fcf7502ce94210800ed49eb53e4e5992ab8b81c5"},
	// 00031 holds proof_contract_identity (GetContractIdentity, the `contractIdentity` member). Its number is the next free one at the time of
	// writing and follows the validator file if that is renumbered.
	{"00031", "4e12e8af196bae8f6812c67c193dfffb44b51197c64f0c5a3bc14efc244f4e1a"},
}

// SchemaVersion is one applied migration of the shared catalog.
type SchemaVersion struct {
	Version string
	SHA256  string
}

// VerifySharedSchema confirms the deploy has applied every migration this service needs, byte for byte.
// The service never performs DDL: a missing, older or altered schema is a startup failure, not something
// to repair. History rows newer than RequiredSchema are expected during a rolling deploy and are ignored.
func (c *Client) VerifySharedSchema(ctx context.Context) error {
	rows, err := c.db.QueryContext(ctx, `SELECT version, sha256 FROM public.certen_schema_history`)
	if err != nil {
		return fmt.Errorf("shared schema history unavailable (run schemamigrate first): %w", err)
	}
	defer rows.Close()
	applied := make(map[string]string)
	for rows.Next() {
		var version, sum string
		if err := rows.Scan(&version, &sum); err != nil {
			return fmt.Errorf("read shared schema history: %w", err)
		}
		applied[version] = sum
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read shared schema history: %w", err)
	}
	return checkSchemaHistory(applied, RequiredSchema)
}

func checkSchemaHistory(applied map[string]string, required []SchemaVersion) error {
	for _, want := range required {
		got, ok := applied[want.Version]
		if !ok {
			return fmt.Errorf("shared schema is older than this service requires: migration %s is not applied", want.Version)
		}
		if got != want.SHA256 {
			return fmt.Errorf("shared schema migration %s has checksum %s, this service requires %s", want.Version, got, want.SHA256)
		}
	}
	return nil
}

// Close closes the database connection and stops the health monitor
func (c *Client) Close() error {
	if c.stopCh != nil {
		close(c.stopCh)
	}
	if c.db != nil {
		c.logger.Println("Closing database connection")
		return c.db.Close()
	}
	return nil
}

// Ping verifies the database connection is alive
func (c *Client) Ping(ctx context.Context) error {
	return c.db.PingContext(ctx)
}

// Health returns database health information
func (c *Client) Health(ctx context.Context) (*HealthStatus, error) {
	status := &HealthStatus{
		CheckedAt: time.Now(),
	}

	// Check connection
	if err := c.db.PingContext(ctx); err != nil {
		status.Healthy = false
		status.Error = err.Error()
		return status, nil
	}

	// Get connection pool stats
	stats := c.db.Stats()
	status.Healthy = true
	status.OpenConnections = stats.OpenConnections
	status.InUse = stats.InUse
	status.Idle = stats.Idle
	status.WaitCount = stats.WaitCount
	status.WaitDuration = stats.WaitDuration
	status.MaxOpenConnections = stats.MaxOpenConnections

	// Get database version
	var version string
	if err := c.db.QueryRowContext(ctx, "SELECT version()").Scan(&version); err == nil {
		status.Version = version
	}

	return status, nil
}

// HealthStatus represents the health status of the database
type HealthStatus struct {
	Healthy            bool          `json:"healthy"`
	Error              string        `json:"error,omitempty"`
	Version            string        `json:"version,omitempty"`
	OpenConnections    int           `json:"open_connections"`
	InUse              int           `json:"in_use"`
	Idle               int           `json:"idle"`
	WaitCount          int64         `json:"wait_count"`
	WaitDuration       time.Duration `json:"wait_duration"`
	MaxOpenConnections int           `json:"max_open_connections"`
	CheckedAt          time.Time     `json:"checked_at"`
}

// ============================================================================
// TRANSACTION SUPPORT
// ============================================================================

// Tx represents a database transaction
type Tx struct {
	tx *sql.Tx
}

// BeginTx starts a new transaction
func (c *Client) BeginTx(ctx context.Context) (*Tx, error) {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	return &Tx{tx: tx}, nil
}

// Commit commits the transaction
func (t *Tx) Commit() error {
	return t.tx.Commit()
}

// Rollback rolls back the transaction
func (t *Tx) Rollback() error {
	return t.tx.Rollback()
}

// Tx returns the underlying *sql.Tx for direct access
func (t *Tx) Tx() *sql.Tx {
	return t.tx
}

// ============================================================================
// QUERY HELPERS
// ============================================================================

// ExecContext executes a query that doesn't return rows
func (c *Client) ExecContext(ctx context.Context, query string, args ...interface{}) (sql.Result, error) {
	return c.db.ExecContext(ctx, query, args...)
}

// QueryContext executes a query that returns rows
func (c *Client) QueryContext(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error) {
	return c.db.QueryContext(ctx, query, args...)
}

// QueryRowContext executes a query that returns at most one row
func (c *Client) QueryRowContext(ctx context.Context, query string, args ...interface{}) *sql.Row {
	return c.db.QueryRowContext(ctx, query, args...)
}
