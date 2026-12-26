package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/certen/proofs-service/pkg/config"
	"github.com/certen/proofs-service/pkg/database"
	"github.com/certen/proofs-service/pkg/server"
)

// service is what the routes are made of.
type service struct {
	cfg        *config.Config
	repos      *database.Repositories
	connected  bool // the shared database answered at the start
	seen       *server.Viewer
	identities server.IdentityProofs
	evidence   func(ctx context.Context, sha string) ([]byte, error)
	level      func(ctx context.Context, core string) (server.Level, error)
	asked      *requests
	logger     *log.Logger
}

// route is one entry of the router. They are a list so that a test can ask every one of them for a payment that is not the caller's (routes_test.go): a new
// route fails it until somebody has written down how it is asked.
type route struct {
	pattern string
	handle  http.HandlerFunc
}

func routes(x service) []route {
	cfg, repos, logger := x.cfg, x.repos, x.logger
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
	bulkHandlers := server.NewBulkHandlers(repos, &server.BulkHandlersConfig{
		ValidatorID:        cfg.ValidatorID,
		RateLimitPerMinute: cfg.RateLimitRequests,
		MaxExportSize:      10000,
	}, logger)
	txCenterHandlers := server.NewTransactionCenterHandlers(repos, cfg.ValidatorID, logger)
	lifecycleHandlers := server.NewIntentLifecycleHandlers(repos, logger)
	recordHandlers := server.NewProofRecordHandlers(repos, logger)
	identityHandlers := server.NewIdentityHandlers(x.identities, logger)
	evidenceHandlers := server.NewEvidenceHandlers(nil, nil, logger)
	if x.seen != nil { // each through the viewer, and none with the payments themselves
		bundleHandlers.WithKernelPayments(x.seen)
		bulkHandlers.WithKernelPayments(x.seen)
		txCenterHandlers.WithKernelPayments(x.seen)
		lifecycleHandlers.WithKernelPayments(x.seen)
		recordHandlers.WithKernelPayments(x.seen)
		evidenceHandlers = server.NewEvidenceHandlers(x.seen, x.evidence, logger).WithLevels(x.level)
	}

	var out []route
	serve := func(pattern string, handle http.HandlerFunc) { out = append(out, route{pattern, handle}) }

	// Numbers for Prometheus, by the same rule as /health: without a login (authIsPublicPath), for they name nobody
	serve("/metrics", x.asked.give)

	// Health check endpoint
	serve("/health", func(w http.ResponseWriter, r *http.Request) {
		status := "healthy"
		if !x.connected {
			status = "degraded"
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprintf(w, `{"status":"%s","service":"proof-service","version":"1.0.0"}`, status)
	})

	// API v1 Proof Discovery endpoints
	serve("/api/v1/proofs/tx/", proofHandlers.HandleGetProofByTxHash)
	serve("/api/v1/proofs/account/", proofHandlers.HandleGetProofsByAccount)
	serve("/api/v1/proofs/batch/", proofHandlers.HandleGetProofsByBatch)
	serve("/api/v1/proofs/anchor/", proofHandlers.HandleGetProofsByAnchor)
	serve("/api/v1/proofs/query", proofHandlers.HandleQueryProofs)
	serve("/api/v1/proofs/chain-tx/", proofHandlers.HandleGetRelatedProofsByChainTx)

	// API v1 Proof Request endpoints
	serve("/api/v1/proofs/request", bundleHandlers.HandleRequestProof)
	serve("/api/v1/proofs/request/", bundleHandlers.HandleGetRequestStatus)
	// Requests that ended, and chain members recorded, since a cursor: the gateway's poller asks once per tick (see request_feed_handlers.go).
	serve("/api/v1/proofs/requests/completed", bundleHandlers.HandleTerminalRequests)

	// API v1 Verification endpoints
	serve("/api/v1/proofs/verify/merkle", bundleHandlers.HandleVerifyMerkle)
	serve("/api/v1/proofs/verify/governance", bundleHandlers.HandleVerifyGovernance)

	// API v1 Statistics and Health endpoints
	serve("/api/v1/proofs/stats", bulkHandlers.HandleGetProofStats)
	serve("/api/v1/system/health", bulkHandlers.HandleGetSystemHealth)

	// API v1 Bulk Export endpoints
	serve("/api/v1/proofs/bulk/export", bulkHandlers.HandleBulkExport)
	serve("/api/v1/proofs/bulk/export/", bulkHandlers.HandleGetExportStatus)

	// API v1 Intent Lifecycle endpoints (PostgreSQL source of truth)
	serve("/api/v1/intent/recent", lifecycleHandlers.HandleListRecent)
	serve("/api/v1/intent/status/", lifecycleHandlers.HandleListByStatus)
	serve("/api/v1/intent/user/", lifecycleHandlers.HandleListByUser)
	serve("/api/v1/intent/tx/", lifecycleHandlers.HandleGetByTxHash)
	serve("/api/v1/intent/", lifecycleHandlers.HandleGetByIntentID)

	// API v1 Transaction Center endpoints (for web app integration)
	serve("/api/v1/intents/", txCenterHandlers.HandleIntentRouting)
	serve("/api/v1/user/", txCenterHandlers.HandleGetUserIntents)
	serve("/api/v1/audit/intents", txCenterHandlers.HandleSearchAuditTrail)
	serve("/api/v1/identities", identityHandlers.Handle)
	serve("/api/v1/identities/", identityHandlers.Handle)
	serve("/api/v1/kernel/evidence/", evidenceHandlers.Handle)

	// Proof records the validators write beside each artifact: the Certen anchor proof, the proof's
	// level record, its external results with their attestations, validator sets and proof requests.
	serve("/api/v1/certen-proofs/", recordHandlers.HandleGetCertenProof)
	serve("/api/v1/validator-sets/", recordHandlers.HandleGetValidatorSet)
	serve("/api/v1/proof-cycles/incomplete", recordHandlers.HandleGetIncompleteProofCycles)
	serve("/api/v1/proof-requests/", recordHandlers.HandleGetProofRequest)

	// Anchor batches as the validators write them, with the counts of the proofs stored against each.
	batchHandlers := server.NewBatchHandlers(repos, logger)
	serve("/api/v1/batches/", batchHandlers.HandleBatches)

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
	serve("/api/v1/proofs/", func(w http.ResponseWriter, r *http.Request) {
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

	return out
}
