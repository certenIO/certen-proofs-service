// Copyright 2025 Certen Protocol
//
// Certen Proof Artifact Service
// A standalone service for storing, retrieving, and exploring proof artifacts
//
// This service provides:
// - REST API for proof discovery and retrieval
// - PostgreSQL storage for proof artifacts
// - Web UI for proof exploration (served separately)

package main

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/certen/proofs-service/pkg/config"
	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/identity"
	"github.com/certen/proofs-service/pkg/proofrequests"
	"github.com/certen/proofs-service/pkg/server"
	"github.com/certen/proofs-service/pkg/startcheck"
)

func main() {
	// `proof-service check` asks all that a start asks, once, prints the answers and starts nothing (startcheck.Table).
	onlyCheck := len(os.Args) == 2 && os.Args[1] == "check"
	if len(os.Args) > 1 && !onlyCheck {
		log.Fatalf("say check, or nothing: %q is not understood", os.Args[1])
	}
	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// Validate configuration
	if os.Getenv("DEVELOPMENT_MODE") == "true" {
		if err := cfg.ValidateForDevelopment(); err != nil {
			log.Fatalf("Configuration validation failed: %v", err)
		}
		log.Println("Running in DEVELOPMENT mode - relaxed security validation")
	} else {
		// Production: always run the strict validator (it was previously never called).
		if err := cfg.Validate(); err != nil {
			log.Fatalf("Configuration validation failed: %v", err)
		}
		// Fail-closed startup guards (P2): never serve the proof corpus
		// unauthenticated in production, and never start without the gateway
		// shared secret (every gateway call would otherwise 401).
		if !authEnforce() {
			log.Fatalf("Refusing to start: auth is not enforced in production (set AUTH_REQUIRED=true, or DEVELOPMENT_MODE=true for local dev)")
		}
		if len(authServiceSecrets()) == 0 {
			log.Fatalf("Refusing to start: PROOFS_SERVICE_TOKEN_SECRET_V1 is not set; all gateway requests would be rejected")
		}
	}

	// Set up logging
	logger := log.New(os.Stdout, "[ProofService] ", log.LstdFlags|log.Lshortfile)
	if err := authStartupCheck(); err != nil {
		logger.Fatalf("refusing to start: %v", err)
	}
	logger.Printf("Starting Certen Proof Artifact Service...")
	logger.Printf("Service ID: %s", cfg.ValidatorID)

	// Connect to database
	logger.Printf("Connecting to database...")
	dbClient, err := database.NewClient(cfg)
	if err != nil {
		if cfg.DatabaseRequired {
			logger.Fatalf("Failed to connect to database (DATABASE_URL): %v", err)
		}
		logger.Printf("WARNING: Database connection failed: %v", err)
		logger.Printf("Service will run with limited functionality")
	} else {
		logger.Printf("Database connected successfully")
		defer dbClient.Close()
		// The deploy applies the shared schema; this service only checks it. Running against a schema
		// older than its SQL would fail request by request, so refuse to start instead.
		verifyCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := dbClient.VerifySharedSchema(verifyCtx)
		cancel()
		if err != nil {
			logger.Fatalf("Shared database schema verification failed (DATABASE_URL): %v", err)
		}
		logger.Printf("Shared database schema verified through migration %s",
			database.RequiredSchema[len(database.RequiredSchema)-1].Version)
	}

	// Create repositories
	var repos *database.Repositories
	if dbClient != nil {
		repos = database.NewRepositories(dbClient)
	}

	// Proof requests are ended here, without a validator, once PROOF_REQUESTS is on (pkg/proofrequests). While the validators' own fulfiller runs it stays off.
	var kernelPayments *proofrequests.Kernel
	var fails func(database.RequestType, time.Time) (time.Time, string) // when a request for an unknown transaction fails; nil: not by this service
	if repos != nil {
		startCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		fulfiller, payments, err := proofrequests.FromEnv(startCtx, os.Getenv, repos, logger)
		cancel()
		if err != nil {
			logger.Fatalf("refusing to start: %v", err)
		}
		kernelPayments = payments
		if fulfiller != nil && !onlyCheck {
			running, stop := context.WithCancel(context.Background())
			defer stop()
			fails = fulfiller.Fails
			go fulfiller.Run(running, 15*time.Second)
			logger.Printf("Proof requests are ended by this service (on-demand deadline %s, on-cadence %s)", fulfiller.OnDemand, fulfiller.OnCadence)
		}
	}
	// What a signed-in user may see of the kernel payments: those of the identities it has proven (pkg/identity).
	identityCtx, cancelIdentity := context.WithTimeout(context.Background(), 10*time.Second)
	identities, err := identity.FromEnv(identityCtx, os.Getenv, logger)
	cancelIdentity()
	if err != nil {
		logger.Fatalf("refusing to start: %v", err)
	}
	var identityProofs server.IdentityProofs // nil when there are none: a nil *identity.Service in it would not be
	if identities != nil {
		identityProofs = identities
	}
	var seen *server.Viewer
	if kernelPayments != nil {
		seen = &server.Viewer{KernelPayments: kernelPayments, Fails: fails}
		if identities != nil {
			seen.Identities = identities
		}
	}
	// What the settings name must belong together: the network of the nodes, and the databases.
	var shared *sql.DB
	if dbClient != nil {
		shared = dbClient.DB()
	}
	checks, err := startChecks(os.Getenv, shared, kernelPayments, identities)
	if err != nil {
		logger.Fatalf("refusing to start: %v", err)
	}
	if onlyCheck {
		if shared == nil {
			checks = append(checks, startcheck.Check{Setting: "DATABASE_URL", Ask: func(context.Context) error { return errors.New("it cannot be opened, as said above") }})
		}
		os.Exit(startcheck.Table(context.Background(), checks, startcheck.Usual, os.Stdout))
	}
	silent, err := startcheck.Ask(context.Background(), checks, startcheck.Usual, logger.Printf)
	if err != nil {
		logger.Fatal(err)
	}
	go func() {
		if err := startcheck.Later(context.Background(), silent, startcheck.Usual, time.Minute, logger.Printf); err != nil {
			logger.Fatal(err)
		}
	}()

	// OUTCOME_EVIDENCE_URL: the inner address on which the outcome worker gives its files.
	var evidenceFile func(ctx context.Context, sha string) ([]byte, error)
	var evidenceLevel func(ctx context.Context, core string) (server.Level, error)
	if v := os.Getenv("OUTCOME_EVIDENCE_URL"); v != "" {
		if seen == nil {
			logger.Fatalf("refusing to start: OUTCOME_EVIDENCE_URL needs OUTCOME_DATABASE_URL, which says whose the evidence is")
		}
		if evidenceFile, err = server.EvidenceFrom(v); err != nil {
			logger.Fatalf("refusing to start: %v", err)
		}
		evidenceLevel = server.LevelsFrom(evidenceFile)
	}

	// Set up HTTP router
	mux := http.NewServeMux()
	asked := newRequests()
	list := routes(service{cfg: cfg, repos: repos, connected: dbClient != nil, seen: seen, identities: identityProofs, evidence: evidenceFile, level: evidenceLevel, asked: asked, logger: logger})
	asked.know(list)
	for _, r := range list {
		mux.HandleFunc(r.pattern, r.handle)
	}

	// Middleware chain (outermost first):
	//   count -> recover -> auth -> rate-limit -> CORS -> preserve-raw-path -> mux
	// recover catches panics; auth short-circuits before CORS and sets the
	// principal; rate-limit (after auth) exempts the trusted gateway.
	//
	// preserve-raw-path sits INNERMOST, immediately outside the mux, so auth
	// still verifies the HMAC over the untouched wire path while ServeMux never
	// sees a path it wants to redirect. See pkg/server/rawpath.go: without it,
	// an acc:// tx hash in the path triggers a 301 that replays the caller's
	// one-time service token and 401s forever.
	logAuthStatus(logger)
	logger.Print(partsOff(os.Getenv))
	startAuthNonceReaper()
	handler := asked.over(recoverMiddleware(logger)(
		authMiddleware(logger)(
			rateLimitMiddleware(
				corsMiddleware(cfg.CORSOrigins)(
					server.PreserveRawPathMiddleware(mux),
				),
			),
		),
	))

	// Create HTTP server
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadTimeout:       30 * time.Second,
		ReadHeaderTimeout: 10 * time.Second, // mitigate Slowloris
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	// Start server in goroutine
	go func() {
		logger.Printf("API server listening on %s", cfg.ListenAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Fatalf("Server error: %v", err)
		}
	}()

	// Wait for interrupt signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	logger.Println("Shutting down server...")

	// Graceful shutdown with timeout
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		logger.Fatalf("Server forced to shutdown: %v", err)
	}

	logger.Println("Server exited gracefully")
}

// corsMiddleware returns a middleware that handles CORS
func corsMiddleware(allowedOrigins []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")

			// Skip CORS headers when no Origin is present (non-browser requests)
			if origin == "" {
				next.ServeHTTP(w, r)
				return
			}

			// Check if origin is allowed. Exact match ONLY — never reflect an
			// arbitrary Origin (a "*" entry would otherwise echo any caller's
			// Origin back, which is worse than a plain wildcard).
			allowed := false
			for _, o := range allowedOrigins {
				if o == origin {
					allowed = true
					break
				}
			}

			if allowed {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
				w.Header().Set("Access-Control-Max-Age", "86400")
			}

			// Handle preflight
			if r.Method == "OPTIONS" {
				w.WriteHeader(http.StatusOK)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
