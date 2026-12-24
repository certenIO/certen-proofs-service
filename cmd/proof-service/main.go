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
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/certen/proofs-service/pkg/config"
	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/identity"
	"github.com/certen/proofs-service/pkg/proofrequests"
	"github.com/certen/proofs-service/pkg/server"
)

func main() {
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
			logger.Fatalf("Failed to connect to database: %v", err)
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
			logger.Fatalf("Shared database schema verification failed: %v", err)
		}
		logger.Printf("Shared database schema verified through migration %s",
			database.RequiredSchema[len(database.RequiredSchema)-1].Version)
	}

	// Create repositories
	var repos *database.Repositories
	if dbClient != nil {
		repos = database.NewRepositories(dbClient)
	}

	// Create HTTP handlers
	proofHandlers := server.NewProofHandlers(repos, cfg.ValidatorID, logger)
	// CERTEN_PINNED_INCARNATION: the Accumulate incarnation (hex32) POST /verify/governance judges G1 evidence against.
	// Unset: callers must pin one in the request. Set and unusable: refuse to start.
	pinnedIncarnation := os.Getenv("CERTEN_PINNED_INCARNATION")
	if err := server.ValidatePinnedIncarnation(pinnedIncarnation); err != nil {
		log.Fatalf("CERTEN_PINNED_INCARNATION is not usable: %v", err)
	}
	bundleHandlers := server.NewBundleHandlers(repos, &server.BundleHandlersConfig{
		ValidatorID:        cfg.ValidatorID,
		RateLimitPerMinute: cfg.RateLimitRequests,
		PinnedIncarnation:  pinnedIncarnation,
	}, logger)
	// Proof requests are ended here, without a validator, once PROOF_REQUESTS is on (pkg/proofrequests). While the validators' own fulfiller runs it stays off.
	var kernelPayments *proofrequests.Kernel
	if repos != nil {
		startCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		fulfiller, payments, err := proofrequests.FromEnv(startCtx, os.Getenv, repos, logger)
		cancel()
		if err != nil {
			logger.Fatalf("refusing to start: %v", err)
		}
		if kernelPayments = payments; kernelPayments != nil {
			bundleHandlers.WithKernelPayments(kernelPayments)
		}
		if fulfiller != nil {
			running, stop := context.WithCancel(context.Background())
			defer stop()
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
	identityHandlers := server.NewIdentityHandlers(nil, logger)
	if identities != nil {
		identityHandlers = server.NewIdentityHandlers(identities, logger)
	}
	var seen *server.Viewer
	if kernelPayments != nil {
		seen = &server.Viewer{KernelPayments: kernelPayments}
		if identities != nil {
			seen.Identities = identities
		}
	}
	// OUTCOME_EVIDENCE_URL: the inner address on which the outcome worker gives its files.
	evidenceHandlers := server.NewEvidenceHandlers(nil, nil, logger)
	if v := os.Getenv("OUTCOME_EVIDENCE_URL"); v != "" {
		if seen == nil {
			logger.Fatalf("refusing to start: OUTCOME_EVIDENCE_URL needs OUTCOME_DATABASE_URL, which says whose the evidence is")
		}
		file, err := server.EvidenceFrom(v)
		if err != nil {
			logger.Fatalf("refusing to start: %v", err)
		}
		evidenceHandlers = server.NewEvidenceHandlers(seen, file, logger)
	}
	bulkHandlers := server.NewBulkHandlers(repos, &server.BulkHandlersConfig{
		ValidatorID:        cfg.ValidatorID,
		RateLimitPerMinute: cfg.RateLimitRequests,
		MaxExportSize:      10000,
	}, logger)
	txCenterHandlers := server.NewTransactionCenterHandlers(repos, cfg.ValidatorID, logger)
	if kernelPayments != nil {
		txCenterHandlers.WithKernelPayments(seen)
		bulkHandlers.WithKernelPayments(seen)
	}
	lifecycleHandlers := server.NewIntentLifecycleHandlers(repos, logger)
	if kernelPayments != nil {
		lifecycleHandlers.WithKernelPayments(seen)
	}

	// Set up HTTP router
	mux := http.NewServeMux()

	// Health check endpoint
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		status := "healthy"
		if dbClient == nil {
			status = "degraded"
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprintf(w, `{"status":"%s","service":"proof-service","version":"1.0.0"}`, status)
	})

	// API v1 Proof Discovery endpoints
	mux.HandleFunc("/api/v1/proofs/tx/", proofHandlers.HandleGetProofByTxHash)
	mux.HandleFunc("/api/v1/proofs/account/", proofHandlers.HandleGetProofsByAccount)
	mux.HandleFunc("/api/v1/proofs/batch/", proofHandlers.HandleGetProofsByBatch)
	mux.HandleFunc("/api/v1/proofs/anchor/", proofHandlers.HandleGetProofsByAnchor)
	mux.HandleFunc("/api/v1/proofs/query", proofHandlers.HandleQueryProofs)
	mux.HandleFunc("/api/v1/proofs/chain-tx/", proofHandlers.HandleGetRelatedProofsByChainTx)

	// API v1 Proof Request endpoints
	mux.HandleFunc("/api/v1/proofs/request", bundleHandlers.HandleRequestProof)
	mux.HandleFunc("/api/v1/proofs/request/", bundleHandlers.HandleGetRequestStatus)
	// Requests that ended, and chain members recorded, since a cursor: the gateway's poller asks once per tick (see request_feed_handlers.go).
	mux.HandleFunc("/api/v1/proofs/requests/completed", bundleHandlers.HandleTerminalRequests)

	// API v1 Verification endpoints
	mux.HandleFunc("/api/v1/proofs/verify/merkle", bundleHandlers.HandleVerifyMerkle)
	mux.HandleFunc("/api/v1/proofs/verify/governance", bundleHandlers.HandleVerifyGovernance)

	// API v1 Statistics and Health endpoints
	mux.HandleFunc("/api/v1/proofs/stats", bulkHandlers.HandleGetProofStats)
	mux.HandleFunc("/api/v1/system/health", bulkHandlers.HandleGetSystemHealth)

	// API v1 Bulk Export endpoints
	mux.HandleFunc("/api/v1/proofs/bulk/export", bulkHandlers.HandleBulkExport)
	mux.HandleFunc("/api/v1/proofs/bulk/export/", bulkHandlers.HandleGetExportStatus)

	// API v1 Intent Lifecycle endpoints (PostgreSQL source of truth)
	mux.HandleFunc("/api/v1/intent/recent", lifecycleHandlers.HandleListRecent)
	mux.HandleFunc("/api/v1/intent/status/", lifecycleHandlers.HandleListByStatus)
	mux.HandleFunc("/api/v1/intent/user/", lifecycleHandlers.HandleListByUser)
	mux.HandleFunc("/api/v1/intent/tx/", lifecycleHandlers.HandleGetByTxHash)
	mux.HandleFunc("/api/v1/intent/", lifecycleHandlers.HandleGetByIntentID)

	// API v1 Transaction Center endpoints (for web app integration)
	mux.HandleFunc("/api/v1/intents/", txCenterHandlers.HandleIntentRouting)
	mux.HandleFunc("/api/v1/user/", txCenterHandlers.HandleGetUserIntents)
	mux.HandleFunc("/api/v1/audit/intents", txCenterHandlers.HandleSearchAuditTrail)
	mux.HandleFunc("/api/v1/identities", identityHandlers.Handle)
	mux.HandleFunc("/api/v1/identities/", identityHandlers.Handle)
	mux.HandleFunc("/api/v1/kernel/evidence/", evidenceHandlers.Handle)

	// Proof records the validators write beside each artifact: the Certen anchor proof, the proof's
	// level record, its external results with their attestations, validator sets and proof requests.
	recordHandlers := server.NewProofRecordHandlers(repos, logger)
	mux.HandleFunc("/api/v1/certen-proofs/", recordHandlers.HandleGetCertenProof)
	mux.HandleFunc("/api/v1/validator-sets/", recordHandlers.HandleGetValidatorSet)
	mux.HandleFunc("/api/v1/proof-cycles/incomplete", recordHandlers.HandleGetIncompleteProofCycles)
	mux.HandleFunc("/api/v1/proof-requests/", recordHandlers.HandleGetProofRequest)

	// Anchor batches as the validators write them, with the counts of the proofs stored against each.
	batchHandlers := server.NewBatchHandlers(repos, logger)
	mux.HandleFunc("/api/v1/batches/", batchHandlers.HandleBatches)

	// The portable proof v2 document: what a verifier needs to check the Accumulate side of a proof offline (RB7b-F30).
	// Its `finality` member (staged finality addenda, V2_SPEC_S7 2.5) is composed at request time from the validators' rows
	// (certen-validator migrations 00027 and 00028), and GET .../finality summarises what they recorded per level.
	portableHandlers := server.NewPortableHandlers(repos.ProofArtifacts, logger).WithFinality(repos.ProofArtifacts).WithContractIdentity(repos.ProofArtifacts)
	if v := os.Getenv("PROOF_V2_LARGE_SERVES_MAX"); v != "" {
		// how many /v2 serves with more than server.LargeServeThresholdBytes of evidence run at once; a bad value stops the service at start
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			log.Fatalf("PROOF_V2_LARGE_SERVES_MAX must be a whole number of at least 1, got %q", v)
		}
		portableHandlers.WithLargeServeLimit(n)
	}
	finalityHandlers := server.NewFinalityHandlers(repos.ProofArtifacts, logger)

	// API v1 Proof Detail endpoints (with sub-paths)
	mux.HandleFunc("/api/v1/proofs/", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case strings.HasSuffix(path, "/v2"):
			portableHandlers.HandleGetProofV2(w, r)
		case strings.HasSuffix(path, "/contract-identity"):
			portableHandlers.HandleGetContractIdentity(w, r)
		case strings.HasSuffix(path, "/finality"):
			finalityHandlers.HandleGetProofFinality(w, r)
		case strings.HasSuffix(path, "/bundle/verify"):
			bundleHandlers.HandleVerifyBundle(w, r)
		case strings.HasSuffix(path, "/bundle"):
			bundleHandlers.HandleDownloadBundle(w, r)
		case strings.HasSuffix(path, "/custody"):
			bundleHandlers.HandleGetCustodyChain(w, r)
		case strings.HasSuffix(path, "/layers"):
			proofHandlers.HandleGetProofLayers(w, r)
		case strings.HasSuffix(path, "/governance"):
			proofHandlers.HandleGetProofGovernance(w, r)
		case strings.HasSuffix(path, "/attestations"):
			proofHandlers.HandleGetProofAttestations(w, r)
		case strings.HasSuffix(path, "/certen"):
			recordHandlers.HandleGetProofCertenProof(w, r)
		case strings.HasSuffix(path, "/cycle"):
			recordHandlers.HandleGetProofCycle(w, r)
		case strings.HasSuffix(path, "/results"):
			recordHandlers.HandleGetProofResults(w, r)
		default:
			proofHandlers.HandleGetProofByID(w, r)
		}
	})

	// Middleware chain (outermost first):
	//   recover -> auth -> rate-limit -> CORS -> preserve-raw-path -> mux
	// recover catches panics; auth short-circuits before CORS and sets the
	// principal; rate-limit (after auth) exempts the trusted gateway.
	//
	// preserve-raw-path sits INNERMOST, immediately outside the mux, so auth
	// still verifies the HMAC over the untouched wire path while ServeMux never
	// sees a path it wants to redirect. See pkg/server/rawpath.go: without it,
	// an acc:// tx hash in the path triggers a 301 that replays the caller's
	// one-time service token and 401s forever.
	logAuthStatus(logger)
	startAuthNonceReaper()
	handler := recoverMiddleware(logger)(
		authMiddleware(logger)(
			rateLimitMiddleware(
				corsMiddleware(cfg.CORSOrigins)(
					server.PreserveRawPathMiddleware(mux),
				),
			),
		),
	)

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
