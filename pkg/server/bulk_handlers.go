// Copyright 2025 Certen Protocol
//
// Bulk Export API Handlers
// Implements endpoints for bulk proof export and audit operations
//
// Endpoints:
// - POST /api/v1/proofs/bulk/export - Export proofs in bulk
// - GET /api/v1/proofs/bulk/export/{job_id} - Get export job status
// - GET /api/v1/proofs/bulk/download/{job_id} - Download export file
// - POST /api/v1/proofs/bulk/verify - Bulk verification
// - GET /api/v1/stats/proofs - Get proof statistics
// - GET /api/v1/stats/system - Get system health

package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/certen/proofs-service/pkg/database"
)

// BulkHandlers provides HTTP handlers for bulk operations
type BulkHandlers struct {
	repos           *database.Repositories
	validatorID     string
	logger          *log.Logger
	rateLimiter     *RateLimiter
	apiKeyValidator *APIKeyValidator
	exportJobs      map[uuid.UUID]*ExportJob
	exportMu        sync.RWMutex
	maxExportSize   int
	startTime       time.Time
	kernelPayments  *Viewer // nil: not known here
}

// BulkHandlersConfig contains configuration for bulk handlers
type BulkHandlersConfig struct {
	ValidatorID        string
	RateLimitPerMinute int
	MaxExportSize      int // Maximum number of proofs in single export
}

// NewBulkHandlers creates new bulk handlers
func NewBulkHandlers(
	repos *database.Repositories,
	config *BulkHandlersConfig,
	logger *log.Logger,
) *BulkHandlers {
	if logger == nil {
		logger = log.New(log.Writer(), "[BulkAPI] ", log.LstdFlags)
	}
	if config == nil {
		config = &BulkHandlersConfig{
			ValidatorID:        "default-validator",
			RateLimitPerMinute: 10, // Lower rate limit for bulk operations
			MaxExportSize:      10000,
		}
	}

	h := &BulkHandlers{
		repos:           repos,
		validatorID:     config.ValidatorID,
		logger:          logger,
		rateLimiter:     NewRateLimiter(config.RateLimitPerMinute),
		apiKeyValidator: NewAPIKeyValidator(repos),
		exportJobs:      make(map[uuid.UUID]*ExportJob),
		maxExportSize:   config.MaxExportSize,
		startTime:       time.Now(),
	}
	// Reap expired export jobs so the in-memory map doesn't grow unbounded.
	go h.reapExpiredExportJobs()
	return h
}

// reapExpiredExportJobs periodically drops export jobs whose 24h ExpiresAt has
// passed. Without it, every export accumulates in `exportJobs` (including its
// gzipped FileData) for the lifetime of the process.
func (h *BulkHandlers) reapExpiredExportJobs() {
	defer func() {
		if r := recover(); r != nil {
			h.logger.Printf("[panic] reapExpiredExportJobs: %v", r)
		}
	}()
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		h.exportMu.Lock()
		for id, job := range h.exportJobs {
			if now.After(job.ExpiresAt) {
				delete(h.exportJobs, id)
			}
		}
		h.exportMu.Unlock()
	}
}

// =============================================================================
// EXPORT JOB TYPES
// =============================================================================

// ExportJob represents a bulk export job
type ExportJob struct {
	JobID          uuid.UUID              `json:"job_id"`
	Status         string                 `json:"status"` // pending, processing, completed, failed
	Format         string                 `json:"format"` // json_lines, csv, parquet
	Request        *BulkExportRequest     `json:"request"`
	TotalCount     int                    `json:"total_count"`
	ProcessedCount int                    `json:"processed_count"`
	FileSizeBytes  int64                  `json:"file_size_bytes"`
	FileData       []byte                 `json:"-"` // Not serialized
	Error          string                 `json:"error,omitempty"`
	CreatedAt      time.Time              `json:"created_at"`
	CompletedAt    *time.Time             `json:"completed_at,omitempty"`
	ExpiresAt      time.Time              `json:"expires_at"`

	caller *Principal // who asked, and so what the job may read of the kernel payments; nil: not known
}

// BulkExportRequest represents a bulk export request
type BulkExportRequest struct {
	AccountURLs     []string               `json:"account_urls,omitempty"`
	DateRange       *DateRange             `json:"date_range,omitempty"`
	ProofTypes      []string               `json:"proof_types,omitempty"`
	GovernanceLevels []string              `json:"governance_levels,omitempty"`
	Status          []string               `json:"status,omitempty"`
	Format          string                 `json:"format"` // json_lines, csv
	IncludeArtifacts bool                  `json:"include_artifacts"`
	IncludeAttestations bool               `json:"include_attestations"`
	Limit           int                    `json:"limit,omitempty"`
}

// DateRange represents a date range for filtering
type DateRange struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// BulkExportResponse represents the response to a bulk export request
type BulkExportResponse struct {
	JobID          uuid.UUID `json:"job_id"`
	Status         string    `json:"status"`
	EstimatedCount int       `json:"estimated_count"`
	Message        string    `json:"message"`
}

// =============================================================================
// BULK EXPORT ENDPOINTS
// =============================================================================

// HandleBulkExport handles POST /api/v1/proofs/bulk/export
func (h *BulkHandlers) HandleBulkExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only POST is allowed")
		return
	}

	// Validate API key
	apiKey, err := h.validateAPIKey(r)
	if err != nil {
		h.writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", err.Error())
		return
	}

	// Check permissions
	if !apiKey.CanBulkDownload {
		h.writeError(w, http.StatusForbidden, "FORBIDDEN", "API key does not have bulk download permission")
		return
	}

	// Check rate limit
	if !h.rateLimiter.AllowWithLimit(apiKey.KeyID.String(), apiKey.RateLimitPerMin) {
		h.writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Rate limit exceeded for bulk operations")
		return
	}

	// Parse request
	var req BulkExportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "Invalid request format")
		return
	}

	// Validate format
	if req.Format != "json_lines" && req.Format != "csv" {
		req.Format = "json_lines" // Default to JSON lines
	}

	// Apply limit
	if req.Limit <= 0 || req.Limit > h.maxExportSize {
		req.Limit = h.maxExportSize
	}

	ctx := r.Context()

	// Estimate count
	filter := h.buildFilter(&req)
	estimatedCount, err := h.repos.ProofArtifacts.CountProofs(ctx, filter)
	if err != nil {
		h.logger.Printf("Error counting proofs: %v", err)
		h.writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to estimate export size")
		return
	}
	kernel, err := h.kernelExports(ctx, &req)
	if err != nil {
		h.logger.Printf("Error reading the kernel payments: %v", err)
		unavailable(h.writeError, w)
		return
	}
	estimatedCount += len(kernel)

	// Create export job
	jobID := uuid.New()
	job := &ExportJob{
		JobID:      jobID,
		Status:     "pending",
		Format:     req.Format,
		Request:    &req,
		TotalCount: estimatedCount,
		CreatedAt:  time.Now(),
		ExpiresAt:  time.Now().Add(24 * time.Hour), // Expire after 24 hours
	}

	if p, ok := PrincipalFrom(ctx); ok {
		job.caller = &p
	}

	h.exportMu.Lock()
	h.exportJobs[jobID] = job
	h.exportMu.Unlock()

	// Start async processing
	go h.processExportJob(job)

	h.writeJSON(w, http.StatusAccepted, BulkExportResponse{
		JobID:          jobID,
		Status:         "pending",
		EstimatedCount: estimatedCount,
		Message:        "Export job created and queued for processing",
	})
}

// job is an export for whom may have it. It holds what its caller may see of the kernel payments, and its count tells of them, so for any other user there is none.
func (h *BulkHandlers) job(ctx context.Context, id uuid.UUID) (*ExportJob, bool) {
	h.exportMu.RLock()
	defer h.exportMu.RUnlock()
	job, ok := h.exportJobs[id]
	if ok && !all(ctx) {
		p, _ := PrincipalFrom(ctx)
		ok = job.caller != nil && *job.caller == p
	}
	return job, ok
}

// HandleGetExportStatus handles GET /api/v1/proofs/bulk/export/{job_id}
func (h *BulkHandlers) HandleGetExportStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only GET is allowed")
		return
	}

	// Extract job ID from path
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/proofs/bulk/export/")
	jobIDStr := strings.TrimSuffix(path, "/")

	jobID, err := uuid.Parse(jobIDStr)
	if err != nil {
		h.writeError(w, http.StatusBadRequest, "INVALID_JOB_ID", "Invalid job ID format")
		return
	}

	job, ok := h.job(r.Context(), jobID)

	if !ok {
		h.writeError(w, http.StatusNotFound, "JOB_NOT_FOUND", fmt.Sprintf("No export job found with ID: %s", jobID))
		return
	}

	// Return job status (without file data)
	h.writeJSON(w, http.StatusOK, job)
}

// HandleDownloadExport handles GET /api/v1/proofs/bulk/download/{job_id}
func (h *BulkHandlers) HandleDownloadExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only GET is allowed")
		return
	}

	// Extract job ID from path
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/proofs/bulk/download/")
	jobIDStr := strings.TrimSuffix(path, "/")

	jobID, err := uuid.Parse(jobIDStr)
	if err != nil {
		h.writeError(w, http.StatusBadRequest, "INVALID_JOB_ID", "Invalid job ID format")
		return
	}

	job, ok := h.job(r.Context(), jobID)

	if !ok {
		h.writeError(w, http.StatusNotFound, "JOB_NOT_FOUND", fmt.Sprintf("No export job found with ID: %s", jobID))
		return
	}

	if job.Status != "completed" {
		h.writeError(w, http.StatusConflict, "JOB_NOT_READY", fmt.Sprintf("Export job status: %s", job.Status))
		return
	}

	if job.FileData == nil || len(job.FileData) == 0 {
		h.writeError(w, http.StatusGone, "FILE_EXPIRED", "Export file has expired or been deleted")
		return
	}

	// Set headers based on format
	var contentType, extension string
	switch job.Format {
	case "csv":
		contentType = "text/csv"
		extension = "csv"
	default:
		contentType = "application/x-ndjson"
		extension = "jsonl"
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"export_%s.%s.gz\"", jobID.String(), extension))
	w.Header().Set("X-Total-Count", strconv.Itoa(job.TotalCount))
	w.Header().Set("X-Processed-Count", strconv.Itoa(job.ProcessedCount))
	w.WriteHeader(http.StatusOK)
	w.Write(job.FileData)
}

// =============================================================================
// BULK VERIFICATION ENDPOINTS
// =============================================================================

// BulkVerifyRequest represents a bulk verification request
type BulkVerifyRequest struct {
	ProofIDs []string `json:"proof_ids"`
}

// BulkVerifyResponse represents bulk verification results
type BulkVerifyResponse struct {
	Results     []ProofVerificationResult `json:"results"`
	TotalCount  int                       `json:"total_count"`
	ValidCount  int                       `json:"valid_count"`
	InvalidCount int                      `json:"invalid_count"`
	ErrorCount  int                       `json:"error_count"`
	VerifiedAt  time.Time                 `json:"verified_at"`
}

// ProofVerificationResult represents a single proof verification result
type ProofVerificationResult struct {
	ProofID       string `json:"proof_id"`
	Status        string `json:"status"` // valid, invalid, error
	IntegrityValid bool  `json:"integrity_valid"`
	QuorumMet     bool   `json:"quorum_met"`
	ErrorMessage  string `json:"error_message,omitempty"`
}

// HandleBulkVerify handles POST /api/v1/proofs/bulk/verify
func (h *BulkHandlers) HandleBulkVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only POST is allowed")
		return
	}

	// Parse request
	var req BulkVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "Invalid request format")
		return
	}

	if len(req.ProofIDs) == 0 {
		h.writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "At least one proof ID is required")
		return
	}

	if len(req.ProofIDs) > 100 {
		h.writeError(w, http.StatusBadRequest, "TOO_MANY_PROOFS", "Maximum 100 proofs per bulk verification request")
		return
	}

	ctx := r.Context()
	results := make([]ProofVerificationResult, 0, len(req.ProofIDs))
	validCount := 0
	invalidCount := 0
	errorCount := 0

	for _, proofIDStr := range req.ProofIDs {
		result := ProofVerificationResult{
			ProofID: proofIDStr,
		}

		proofID, err := uuid.Parse(proofIDStr)
		if err != nil {
			result.Status = "error"
			result.ErrorMessage = "Invalid proof ID format"
			errorCount++
			results = append(results, result)
			continue
		}

		// Verify integrity
		integrityValid, err := h.repos.ProofArtifacts.VerifyArtifactIntegrity(ctx, proofID)
		if err != nil {
			result.Status = "error"
			result.ErrorMessage = fmt.Sprintf("Verification failed: %v", err)
			errorCount++
			results = append(results, result)
			continue
		}
		result.IntegrityValid = integrityValid

		// Check attestation quorum
		attestations, err := h.repos.ProofArtifacts.GetProofAttestationsByProof(ctx, proofID)
		if err == nil {
			validAttestations := 0
			for _, att := range attestations {
				if att.SignatureValid {
					validAttestations++
				}
			}
			result.QuorumMet = validAttestations >= 3 // 2/3+1 of 4 validators
		}

		if result.IntegrityValid && result.QuorumMet {
			result.Status = "valid"
			validCount++
		} else {
			result.Status = "invalid"
			invalidCount++
		}

		results = append(results, result)
	}

	h.writeJSON(w, http.StatusOK, BulkVerifyResponse{
		Results:      results,
		TotalCount:   len(req.ProofIDs),
		ValidCount:   validCount,
		InvalidCount: invalidCount,
		ErrorCount:   errorCount,
		VerifiedAt:   time.Now().UTC(),
	})
}

// =============================================================================
// STATISTICS ENDPOINTS
// =============================================================================

// ProofStatistics represents proof statistics - matches frontend ProofStatistics type
type ProofStatistics struct {
	TotalProofs      int64                 `json:"total_proofs"`
	ProofsByStatus   map[string]int64      `json:"proofs_by_status"`
	ProofsByType     map[string]int64      `json:"proofs_by_type"`
	ProofsByGovLevel map[string]int64      `json:"proofs_by_gov_level"`
	AttestationStats AttestationStatistics `json:"attestation_stats"`
	TimeWindows      TimeWindows           `json:"time_windows"`
	GeneratedAt      time.Time             `json:"generated_at"`
}

// TimeWindows wraps time window statistics
type TimeWindows struct {
	Last24h TimeWindowStats `json:"last_24h"`
	Last7d  TimeWindowStats `json:"last_7d"`
}

// AttestationStatistics represents attestation-related statistics - matches frontend
type AttestationStatistics struct {
	TotalAttestations  int64   `json:"total_attestations"`
	UniqueValidators   int64   `json:"unique_validators"`
	QuorumRate         float64 `json:"quorum_rate"`
	ValidAttestations  int64   `json:"valid_attestations,omitempty"`
	AveragePerProof    float64 `json:"average_per_proof,omitempty"`
}

// TimeWindowStats represents statistics for a time window
type TimeWindowStats struct {
	ProofsCreated     int64 `json:"proofs_created"`
	ProofsVerified    int64 `json:"proofs_verified"`
	BundlesDownloaded int64 `json:"bundles_downloaded"`
}

// HandleGetProofStats handles GET /api/v1/stats/proofs
func (h *BulkHandlers) HandleGetProofStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only GET is allowed")
		return
	}

	ctx := r.Context()

	// Get total counts
	totalProofs, _ := h.repos.ProofArtifacts.CountProofs(ctx, nil)

	// Get proofs by status - only show meaningful workflow statuses
	proofsByStatus := make(map[string]int64)

	// Pending: proofs waiting to be processed
	pendingStatus := database.ProofStatusPending
	pendingCount, _ := h.repos.ProofArtifacts.CountProofs(ctx, &database.ProofArtifactFilter{Status: &pendingStatus})
	proofsByStatus["pending"] = int64(pendingCount)

	// Batched: proofs grouped into a batch
	batchedStatus := database.ProofStatusBatched
	batchedCount, _ := h.repos.ProofArtifacts.CountProofs(ctx, &database.ProofArtifactFilter{Status: &batchedStatus})
	proofsByStatus["batched"] = int64(batchedCount)

	// Failed: proofs that encountered errors
	failedStatus := database.ProofStatusFailed
	failedCount, _ := h.repos.ProofArtifacts.CountProofs(ctx, &database.ProofArtifactFilter{Status: &failedStatus})
	proofsByStatus["failed"] = int64(failedCount)

	// Complete: proofs with confirmed anchors (successful proof cycle)
	completeCount, _ := h.repos.ProofArtifacts.CountCompletedProofs(ctx)
	proofsByStatus["complete"] = int64(completeCount)

	// Get proofs by type - count by related table entries, not proof_type column
	// These represent proofs that have the actual proof data
	proofsByType := make(map[string]int64)

	// Merkle: proofs with L1/L2/L3 chained proof layers
	merkleCount, _ := h.repos.ProofArtifacts.CountProofsWithChainedLayers(ctx)
	proofsByType["merkle"] = int64(merkleCount)

	// Governance: proofs with G0/G1/G2 governance levels
	govCount, _ := h.repos.ProofArtifacts.CountProofsWithGovernanceLevels(ctx)
	proofsByType["governance"] = int64(govCount)

	// Anchor: proofs with external chain anchors
	anchorCount, _ := h.repos.ProofArtifacts.CountProofsWithAnchors(ctx)
	proofsByType["anchor"] = int64(anchorCount)

	// Get proofs by governance level with user-friendly names
	// Note: These are Accumulate-side governance proofs for the intent transaction
	// Full Certen proof also includes L1-L3 chained proofs + BLS attestations
	proofsByGovLevel := make(map[string]int64)
	govLevelNames := map[database.GovernanceLevel]string{
		database.GovLevelG0: "Finality",    // G0: Intent included in Accumulate block
		database.GovLevelG1: "Authority",   // G1: Key page authority verified
		database.GovLevelG2: "Intent Proof", // G2: Intent outcome binding (Accumulate-side)
	}
	for _, level := range []database.GovernanceLevel{
		database.GovLevelG0,
		database.GovLevelG1,
		database.GovLevelG2,
	} {
		levelCopy := level
		count, _ := h.repos.ProofArtifacts.CountProofs(ctx, &database.ProofArtifactFilter{GovLevel: &levelCopy})
		displayName := govLevelNames[level]
		proofsByGovLevel[displayName] = int64(count)
	}

	// Get attestation stats
	attestationStats := h.getAttestationStats(ctx)

	// Get time window stats
	now := time.Now()
	last24h := now.Add(-24 * time.Hour)
	last7d := now.Add(-7 * 24 * time.Hour)

	last24hStats := h.getTimeWindowStats(ctx, last24h, now)
	last7dStats := h.getTimeWindowStats(ctx, last7d, now)

	stats := ProofStatistics{
		TotalProofs:      int64(totalProofs),
		ProofsByStatus:   proofsByStatus,
		ProofsByType:     proofsByType,
		ProofsByGovLevel: proofsByGovLevel,
		AttestationStats: attestationStats,
		TimeWindows: TimeWindows{
			Last24h: last24hStats,
			Last7d:  last7dStats,
		},
		GeneratedAt: time.Now().UTC(),
	}

	h.writeJSON(w, http.StatusOK, stats)
}

// SystemHealth represents system health status - matches frontend SystemHealth type
type SystemHealth struct {
	Status        string           `json:"status"` // healthy, degraded, unhealthy
	Version       string           `json:"version"`
	UptimeSeconds int64            `json:"uptime_seconds"`
	Components    HealthComponents `json:"components"`
	Timestamp     time.Time        `json:"timestamp"`
}

// HealthComponents contains health status of all system components
type HealthComponents struct {
	Database           DatabaseHealth    `json:"database"`
	AccumulateClient   ClientHealth      `json:"accumulate_client"`
	AnchorService      AnchorHealth      `json:"anchor_service"`
	AttestationService AttestationHealth `json:"attestation_service"`
}

// DatabaseHealth represents database component health
type DatabaseHealth struct {
	Status    string `json:"status"`
	LatencyMs int64  `json:"latency_ms"`
}

// ClientHealth represents client connection health
type ClientHealth struct {
	Status    string `json:"status"`
	Connected bool   `json:"connected"`
}

// AnchorHealth represents anchor service health
type AnchorHealth struct {
	Status       string `json:"status"`
	LastAnchorAt string `json:"last_anchor_at,omitempty"`
}

// AttestationHealth represents attestation service health
type AttestationHealth struct {
	Status           string `json:"status"`
	ActiveValidators int    `json:"active_validators"`
}

// HandleGetSystemHealth handles GET /api/v1/system/health
func (h *BulkHandlers) HandleGetSystemHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only GET is allowed")
		return
	}

	ctx := r.Context()

	// Check database connectivity and measure latency
	dbStatus := "healthy"
	var dbLatencyMs int64 = 0
	dbStart := time.Now()
	if _, err := h.repos.ProofArtifacts.CountProofs(ctx, nil); err != nil {
		dbStatus = "unhealthy"
	} else {
		dbLatencyMs = time.Since(dbStart).Milliseconds()
	}

	// Count active validators (unique validators with recent attestations)
	activeValidators := 0
	if h.repos != nil && h.repos.ProofArtifacts != nil {
		activeValidators, _ = h.repos.ProofArtifacts.CountUniqueValidators(ctx)
	}

	// Get last anchor time
	lastAnchorAt := ""
	if h.repos != nil && h.repos.ProofArtifacts != nil {
		if lastAnchor, err := h.repos.ProofArtifacts.GetLastAnchorTime(ctx); err == nil && lastAnchor != nil {
			lastAnchorAt = lastAnchor.Format(time.RFC3339)
		}
	}

	// Determine overall status
	overallStatus := "healthy"
	if dbStatus == "unhealthy" {
		overallStatus = "unhealthy"
	} else if dbLatencyMs > 1000 {
		overallStatus = "degraded"
	}

	health := SystemHealth{
		Status:        overallStatus,
		Version:       "1.0.0",
		UptimeSeconds: int64(time.Since(h.startTime).Seconds()),
		Components: HealthComponents{
			Database: DatabaseHealth{
				Status:    dbStatus,
				LatencyMs: dbLatencyMs,
			},
			AccumulateClient: ClientHealth{
				Status:    "healthy",
				Connected: true,
			},
			AnchorService: AnchorHealth{
				Status:       "healthy",
				LastAnchorAt: lastAnchorAt,
			},
			AttestationService: AttestationHealth{
				Status:           "healthy",
				ActiveValidators: activeValidators,
			},
		},
		Timestamp: time.Now().UTC(),
	}

	h.writeJSON(w, http.StatusOK, health)
}

// =============================================================================
// HELPER METHODS
// =============================================================================

func (h *BulkHandlers) buildFilter(req *BulkExportRequest) *database.ProofArtifactFilter {
	filter := &database.ProofArtifactFilter{
		Limit: req.Limit,
	}

	if len(req.AccountURLs) > 0 {
		filter.AccountURLs = req.AccountURLs
	}

	if req.DateRange != nil {
		filter.CreatedAfter = &req.DateRange.Start
		filter.CreatedBefore = &req.DateRange.End
	}

	if len(req.Status) > 0 {
		filter.Statuses = req.Status
	}

	if len(req.GovernanceLevels) > 0 {
		filter.GovernanceLevels = req.GovernanceLevels
	}

	return filter
}

func (h *BulkHandlers) processExportJob(job *ExportJob) {
	defer func() {
		if r := recover(); r != nil {
			h.logger.Printf("[panic] processExportJob: %v", r)
		}
	}()
	// Runs in a detached goroutine after the HTTP request returns, so the
	// request context is already cancelled — use a fresh context, but bound it
	// with a timeout so a runaway export query can't hang the goroutine forever.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if job.caller != nil {
		ctx = WithPrincipal(ctx, *job.caller)
	}

	// Update status to processing
	h.exportMu.Lock()
	job.Status = "processing"
	h.exportMu.Unlock()

	// Build filter
	filter := h.buildFilter(job.Request)

	// Query proofs (use full export query for complete artifact data)
	proofs, err := h.repos.ProofArtifacts.QueryProofsForExport(ctx, filter)
	if err != nil {
		h.exportMu.Lock()
		job.Status = "failed"
		job.Error = fmt.Sprintf("Failed to query proofs: %v", err)
		h.exportMu.Unlock()
		return
	}

	kernel, err := h.kernelExports(ctx, job.Request)
	if err != nil {
		h.exportMu.Lock()
		job.Status = "failed"
		job.Error = kernelUnavailableText
		h.exportMu.Unlock()
		h.logger.Printf("Export job %s: %v", job.JobID, err)
		return
	}
	proofs, kernel = newest(proofs, kernel, job.Request.Limit)

	// When attestations are requested, fetch them for ALL proofs in one query
	// (keyed by proof_id) instead of issuing one query per proof (N+1).
	var attByProof map[uuid.UUID][]database.ProofAttestation
	if job.Request.IncludeAttestations {
		proofIDs := make([]uuid.UUID, 0, len(proofs))
		for _, p := range proofs {
			proofIDs = append(proofIDs, p.ProofID)
		}
		attByProof, err = h.repos.ProofArtifacts.GetProofAttestationsByProofs(ctx, proofIDs)
		if err != nil {
			h.exportMu.Lock()
			job.Status = "failed"
			job.Error = fmt.Sprintf("Failed to query attestations: %v", err)
			h.exportMu.Unlock()
			return
		}
	}

	// Generate export file
	var buf bytes.Buffer
	gzWriter := gzip.NewWriter(&buf)

	switch job.Format {
	case "csv":
		h.writeCSVExport(gzWriter, proofs, kernel, job, attByProof)
	default:
		h.writeJSONLinesExport(gzWriter, proofs, kernel, job, attByProof)
	}

	gzWriter.Close()

	// Update job with results
	h.exportMu.Lock()
	job.FileData = buf.Bytes()
	job.FileSizeBytes = int64(len(job.FileData))
	job.ProcessedCount = len(proofs) + len(kernel)
	job.Status = "completed"
	completedAt := time.Now()
	job.CompletedAt = &completedAt
	h.exportMu.Unlock()

	h.logger.Printf("Export job %s completed: %d proofs, %d bytes", job.JobID, len(proofs), job.FileSizeBytes)
}

func (h *BulkHandlers) writeJSONLinesExport(w io.Writer, proofs []database.ProofArtifact, kernel []kernelExport, job *ExportJob, attByProof map[uuid.UUID][]database.ProofAttestation) {
	encoder := json.NewEncoder(w)

	for _, proof := range proofs {
		record := map[string]interface{}{
			"proof_id":           proof.ProofID,
			"proof_type":         string(proof.ProofType),
			"accum_tx_hash":      proof.AccumTxHash,
			"account_url":        proof.AccountURL,
			"gov_level":          govLevelToString(proof.GovLevel),
			"status":             string(proof.Status),
			"created_at":         proof.CreatedAt,
			"anchored_at":        proof.AnchoredAt,
			"verified_at":        proof.VerifiedAt,
			"anchor_chain":       stringPtrOrEmpty(proof.AnchorChain),
			"anchor_tx_hash":     stringPtrOrEmpty(proof.AnchorTxHash),
			"anchor_block_number": int64PtrOrZero(proof.AnchorBlockNumber),
		}

		if job.Request.IncludeAttestations {
			record["attestations"] = attByProof[proof.ProofID]
		}

		encoder.Encode(record)
	}
	for _, k := range kernel {
		encoder.Encode(k.record())
	}
}

func (h *BulkHandlers) writeCSVExport(w io.Writer, proofs []database.ProofArtifact, kernel []kernelExport, job *ExportJob, attByProof map[uuid.UUID][]database.ProofAttestation) {
	csvWriter := csv.NewWriter(w)
	defer csvWriter.Flush()

	// Write header
	header := []string{
		"proof_id", "proof_type", "accum_tx_hash", "account_url",
		"gov_level", "status", "created_at", "anchored_at", "verified_at",
		"anchor_chain", "anchor_tx_hash", "anchor_block_number",
	}
	if job.Request.IncludeAttestations {
		header = append(header, "attestation_count", "quorum_met")
	}
	if h.kernelPayments != nil {
		header = append(header, kernelColumns...)
	}
	csvWriter.Write(header)

	for _, proof := range proofs {
		record := []string{
			proof.ProofID.String(),
			string(proof.ProofType),
			proof.AccumTxHash,
			proof.AccountURL,
			govLevelToString(proof.GovLevel),
			string(proof.Status),
			proof.CreatedAt.Format(time.RFC3339),
			timeOrEmpty(proof.AnchoredAt),
			timeOrEmpty(proof.VerifiedAt),
			stringPtrOrEmpty(proof.AnchorChain),
			stringPtrOrEmpty(proof.AnchorTxHash),
			int64PtrToString(proof.AnchorBlockNumber),
		}

		if job.Request.IncludeAttestations {
			attestations := attByProof[proof.ProofID]
			validCount := 0
			for _, att := range attestations {
				if att.SignatureValid {
					validCount++
				}
			}
			record = append(record, strconv.Itoa(len(attestations)))
			record = append(record, strconv.FormatBool(validCount >= 3))
		}

		if h.kernelPayments != nil {
			record = append(record, make([]string, len(kernelColumns))...)
		}
		csvWriter.Write(record)
	}
	for _, k := range kernel {
		csvWriter.Write(k.csv(job.Request.IncludeAttestations))
	}
}

func (h *BulkHandlers) getAttestationStats(ctx context.Context) AttestationStatistics {
	stats := AttestationStatistics{}

	// Get all attestations count
	totalCount, _ := h.repos.ProofArtifacts.CountAttestations(ctx, nil)
	stats.TotalAttestations = int64(totalCount)

	// Get valid attestations count
	validOnly := true
	validCount, _ := h.repos.ProofArtifacts.CountAttestations(ctx, &validOnly)
	stats.ValidAttestations = int64(validCount)

	// Get unique validators count
	uniqueValidators, _ := h.repos.ProofArtifacts.CountUniqueValidators(ctx)
	stats.UniqueValidators = int64(uniqueValidators)

	// Calculate quorum rate based on confirmed anchors (more meaningful metric)
	// since the attestation quorum check requires 3+ attestations which isn't always met
	totalProofs, _ := h.repos.ProofArtifacts.CountProofs(ctx, nil)
	if totalProofs > 0 {
		stats.AveragePerProof = float64(totalCount) / float64(totalProofs)

		// Count proofs with confirmed anchors as "achieved quorum"
		// (anchor confirmation requires successful consensus)
		confirmedCount, _ := h.repos.ProofArtifacts.CountProofsWithConfirmedAnchors(ctx,
			time.Time{}, time.Now().Add(time.Hour)) // All time
		stats.QuorumRate = float64(confirmedCount) / float64(totalProofs) * 100.0
	}

	return stats
}

func (h *BulkHandlers) getTimeWindowStats(ctx context.Context, start, end time.Time) TimeWindowStats {
	stats := TimeWindowStats{}

	filter := &database.ProofArtifactFilter{
		CreatedAfter:  &start,
		CreatedBefore: &end,
	}

	count, _ := h.repos.ProofArtifacts.CountProofs(ctx, filter)
	stats.ProofsCreated = int64(count)

	// Count proofs that have confirmed anchors (this is a more meaningful "verified" metric)
	// since the status field isn't always updated properly
	confirmedCount, _ := h.repos.ProofArtifacts.CountProofsWithConfirmedAnchors(ctx, start, end)
	stats.ProofsVerified = int64(confirmedCount)

	stats.BundlesDownloaded, _ = h.repos.ProofArtifacts.CountBundleDownloads(ctx, start, end)

	return stats
}

func (h *BulkHandlers) validateAPIKey(r *http.Request) (*database.APIKey, error) {
	apiKey := r.Header.Get("X-API-Key")
	if apiKey == "" && r.Method == http.MethodGet {
		// Only a read may carry the key in the URL (a status poll); a state-changing call takes it from the header.
		apiKey = r.URL.Query().Get("api_key")
	}
	if apiKey == "" {
		return nil, fmt.Errorf("API key is required for bulk operations")
	}
	return h.apiKeyValidator.Validate(r.Context(), apiKey)
}

func (h *BulkHandlers) writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		h.logger.Printf("Error encoding response: %v", err)
	}
}

func (h *BulkHandlers) writeError(w http.ResponseWriter, status int, code, message string) {
	h.writeJSON(w, status, map[string]interface{}{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

func stringOrEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func timeOrEmpty(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format(time.RFC3339)
}

func int64OrEmpty(i *int64) string {
	if i == nil {
		return ""
	}
	return strconv.FormatInt(*i, 10)
}

// stringPtrOrEmpty is an alias for stringOrEmpty for clarity
func stringPtrOrEmpty(s *string) string {
	return stringOrEmpty(s)
}

// int64PtrToString converts an int64 pointer to string
func int64PtrToString(i *int64) string {
	return int64OrEmpty(i)
}

// int64PtrOrZero returns the value or 0 if nil
func int64PtrOrZero(i *int64) int64 {
	if i == nil {
		return 0
	}
	return *i
}

// govLevelToString converts a GovernanceLevel pointer to string
func govLevelToString(g *database.GovernanceLevel) string {
	if g == nil {
		return ""
	}
	return string(*g)
}
