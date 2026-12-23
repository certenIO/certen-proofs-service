package main

import "strings"

// The pinned sources. A change of either is a new lift: run the tool again and review the diff.
const (
	ivCommit = "5abef2fbc921b002e24dc40b5cbe170bd72b4ea0"
	maCommit = "a8c9131ec48bce668c5d70ec2ae4e115e09b1386"
)

var commits = map[string]string{"iv": ivCommit, "ma": maCommit}

type item struct{ repo, path string }

// dirs are lifted whole: code, tests and fixtures.
var dirs = []item{
	{"iv", "pkg/envvar"},
	{"iv", "pkg/supportedchains"},
	{"iv", "pkg/ethrpc"},
	{"iv", "pkg/ethproof"},
	{"iv", "pkg/metrics"},
	{"iv", "pkg/finality"},
	{"iv", "pkg/contractidentity"},
	{"iv", "pkg/kernel/derivation"},
	{"iv", "pkg/config"}, // database.Client is built from its Config
	{"iv", "internal/testdb"},
	{"iv", "db"}, // the schema stream, so the table writers' tests need no other repository
	{"iv", "pkg/database/testdata/s8shape"},
	{"ma", "pkg/canon"},
}

// leftOut are files of a lifted directory that are not lifted, each with the reason and what covers it here.
var leftOut = map[string]string{
	"pkg/finality/neutrality_test.go":        "the test of what the addendum repository writes is extracted; the rest checks the validator's own main.go, finality_start.go, consensus packages and go.mod, which are not here",
	"pkg/finality/portable_carriage_test.go": "needs the portable document type, whose package brings in the Accumulate client and CometBFT; the same test runs in pkg/server, which already has that type, as TestASectionCarriedInThePortableDocumentRoundTripsAndParsesUnchanged",
}

var wholeFiles = []item{
	{"iv", "pkg/chain/strategy/capture_hooks.go"},
	{"iv", "pkg/chain/strategy/evm_observer.go"},
	{"iv", "pkg/chain/strategy/unproven_settlement.go"},
	{"iv", "pkg/execution/state_proof.go"},
	// Scripts that tests of pkg/database and pkg/finality run or read. Nothing else uses them.
	{"iv", "pr/rb12-capture-gaps.sh"},
	{"iv", "pr/rb11-deploy-check.sh"},
	{"iv", "pr/finality-pins-sync.mjs"},
	{"iv", ".github/workflows/finality-pins-sync.yml"},
	{"iv", "pkg/kernel/outcome/repository.go"},
	{"iv", "pkg/database/client.go"},
	{"iv", "pkg/database/errors.go"},
	{"iv", "pkg/database/transaction_key.go"},
	{"iv", "pkg/database/intent_lifecycle_types.go"},
	{"iv", "pkg/database/repository_intent_lifecycle.go"},
	{"iv", "pkg/database/intent_member_outcomes.go"},
	{"iv", "pkg/database/member_write_backs.go"},
	{"iv", "pkg/database/finality_addenda.go"},
	{"iv", "pkg/database/finality_capture.go"},
	{"iv", "pkg/database/finality_status.go"},
	{"iv", "pkg/database/contract_identity.go"},
	{"iv", "pkg/database/contract_identity_compose.go"},
	{"iv", "pkg/database/contract_identity_finish.go"},
	{"iv", "pkg/database/proof_v2_shadow.go"},
	{"iv", "pkg/chain/strategy/evm_observer_finality_test.go"},
	{"iv", "pkg/chain/strategy/evm_observer_proofs_test.go"},
	{"iv", "pkg/chain/strategy/evm_observer_supported_test.go"},
	{"iv", "pkg/chain/strategy/redact_sinks_b14a_test.go"},
	{"iv", "pkg/execution/state_proof_rb5_test.go"},
	{"iv", "pkg/execution/state_proof_freeze_test.go"},
	{"iv", "pkg/execution/result_event_gate_rb4_test.go"},
	{"iv", "pkg/database/contract_identity_e2e_test.go"},
	{"iv", "pkg/database/contract_identity_finish_test.go"},
	{"iv", "pkg/database/contract_identity_finish_wait_test.go"},
	{"iv", "pkg/database/contract_identity_test.go"},
	{"iv", "pkg/database/db_pool_budget_test.go"},
	{"iv", "pkg/database/execution_outcome_states_test.go"},
	{"iv", "pkg/database/finality_addenda_legblock_guard_test.go"},
	{"iv", "pkg/database/finality_addenda_ownhash_guard_test.go"},
	{"iv", "pkg/database/finality_addenda_searchpath_test.go"},
	{"iv", "pkg/database/finality_addenda_test.go"},
	{"iv", "pkg/database/finality_append_test.go"},
	{"iv", "pkg/database/finality_capture_bounds_test.go"},
	{"iv", "pkg/database/finality_capture_gap_rb12_test.go"},
	{"iv", "pkg/database/finality_capture_mut_test.go"},
	{"iv", "pkg/database/finality_capture_order_test.go"},
	{"iv", "pkg/database/finality_capture_plan_rb12_test.go"},
	{"iv", "pkg/database/finality_capture_putblock_test.go"},
	{"iv", "pkg/database/finality_capture_script_rb12_test.go"},
	{"iv", "pkg/database/finality_guard_test.go"},
	{"iv", "pkg/database/finality_index_arb_pg_test.go"},
	{"iv", "pkg/database/finality_index_pg_test.go"},
	{"iv", "pkg/database/finality_legacy_test.go"},
	{"iv", "pkg/database/finality_legsource_test.go"},
	{"iv", "pkg/database/finality_spine_test.go"},
	{"iv", "pkg/database/finality_status_capture_test.go"},
	{"iv", "pkg/database/finality_status_guard_test.go"},
	{"iv", "pkg/database/finality_status_mut_test.go"},
	{"iv", "pkg/database/finality_status_pins_test.go"},
	{"iv", "pkg/database/intent_failure_class_test.go"},
	{"iv", "pkg/database/lifecycle_proof_cycle_shape_test.go"},
	{"iv", "pkg/database/lifecycle_times_test.go"},
	{"iv", "pkg/database/member_outcome_corrections_test.go"},
	{"iv", "pkg/database/member_start_failure_guard_test.go"},
	{"iv", "pkg/database/proof_v2_portable_test.go"},
	{"iv", "pkg/database/proof_v2_shadow_test.go"},
}

type extractSpec struct {
	repo, source, dest string
	decls              []string
	pkgName            string // when the destination is another package
}

func (x extractSpec) pkg() string {
	if x.pkgName != "" {
		return x.pkgName
	}
	d := x.dest[:strings.LastIndex(x.dest, "/")]
	return d[strings.LastIndex(d, "/")+1:]
}

// importNames are package names that are not the last element of their import path.
var importNames = map[string]string{
	"github.com/ethereum/go-ethereum":                    "ethereum",
	"github.com/consensys/gnark-crypto/ecc/bls12-381":    "bls12381",
	"gitlab.com/accumulatenetwork/accumulate/pkg/api/v3": "api",
}

var extracts = []extractSpec{
	{repo: "iv", source: "pkg/finality/neutrality_test.go", dest: "pkg/finality/neutrality_test.go", decls: []string{"sqlWrite", "TestAddendumRepositoryWritesOnlyItsOwnTable"}},
	{repo: "iv", source: "pkg/chain/strategy/interface.go", dest: "pkg/chain/strategy/interface.go", decls: []string{"ObservationResult", "EventLog"}},
	{repo: "iv", source: "pkg/chain/strategy/redact_b15_test.go", dest: "pkg/chain/strategy/redact_b15_test.go", decls: []string{"b15Key", "b15TronNode", "TestB15_D3_TheTronPathLogsNoProviderKey"}},
	{repo: "iv", source: "pkg/midnight/observer.go", dest: "pkg/midnight/observer.go", decls: []string{"Observation", "Call", "Output"}},
	{repo: "iv", source: "pkg/crypto/bls/bls.go", dest: "pkg/finality/adiri/chainbls/chainbls.go", decls: []string{"PublicKey", "Signature", "PublicKeyFromBytes", "SignatureFromBytes", "SignatureDST",
		"ValidateBLSPublicKeySubgroup", "ValidateBLSSignatureSubgroup", "VerifyAggregateSignature",
		"Initialize", "initOnce", "PublicKeySize", "AggregatePublicKeys", "PublicKey.Verify", "hashToG1", "hashToCurveG1"}},
	// Only the fixture generators and tests of pkg/finality/adiri sign; they make synthetic committees.
	{repo: "iv", source: "pkg/crypto/bls/bls.go", dest: "pkg/finality/adiri/chainbls/synthetic_signer.go", decls: []string{"PrivateKey", "GenerateKeyPairFromSeed", "PrivateKey.PublicKey", "PrivateKey.Sign", "PublicKey.Bytes", "Signature.Bytes", "AggregateSignatures"}},
	{repo: "iv", source: "pkg/execution/external_chain_result.go", dest: "pkg/execution/external_chain_result.go", decls: []string{"LogEntry", "ExpectedEvent", "ExpectedStateSlot"}},
	{repo: "iv", source: "pkg/execution/effects_shortfall.go", dest: "pkg/execution/effects_shortfall.go", decls: []string{"eventPresent"}},
	{repo: "iv", source: "pkg/execution/effects_shortfall_test.go", dest: "pkg/execution/effects_shortfall_test.go", decls: []string{"TestEventPresenceFollowsTheSuccessGatesRule"}},
	{repo: "iv", source: "pkg/execution/leg_calls.go", dest: "pkg/execution/leg_calls.go", decls: []string{"decodeHexBytes"}},
	{repo: "iv", source: "pkg/execution/member_execution.go", dest: "pkg/execution/member_execution.go", decls: []string{"slotsHoldAt"}},
	{repo: "iv", source: "pkg/execution/reverted_call.go", dest: "pkg/execution/reverted_call.go", decls: []string{"readErr", "chainReadError", "chainReadError.Error", "chainReadError.Unwrap", "IsChainReadError"}},
	{repo: "iv", source: "pkg/database/proof_artifact_repository_test.go", dest: "pkg/database/main_test.go", decls: []string{"testDB", "TestMain"}},
	{repo: "iv", source: "pkg/database/proof_records_repository_test.go", dest: "pkg/database/require_test.go", decls: []string{"requireTestDB"}},
	{repo: "iv", source: "pkg/database/transaction_key_test.go", dest: "pkg/database/transaction_key_test.go", decls: []string{"TestTransactionHashKey"}},
	{repo: "iv", source: "pkg/database/evidence_repair.go", dest: "pkg/database/evidence_repair.go", decls: []string{"recordCorrection"}},
	// All of the leg evaluation but FromCertified, which takes the validator's own observation type.
	{repo: "iv", source: "pkg/kernel/outcome/outcome.go", dest: "pkg/kernel/outcome/outcome.go", decls: []string{"Certifying", "ReasonWindowPassed", "AttemptSent", "IsOpen", "SettledLog", "ChainView", "LegRecord",
		"ErrForeignLeaf", "ErrNoCode", "Evaluate", "Summary", "Summarize", "legName"}},
	{repo: "iv", source: "pkg/kernel/outcome/outcome_test.go", dest: "pkg/kernel/outcome/outcome_test.go", decls: []string{"fakeChain", "fakeChain.Finalized", "fakeChain.IsUsed", "fakeChain.Epoch", "fakeChain.SettledLogs",
		"tx", "openLeg", "chainAt", "TestSettledOnlyOnTheLocalLeafInAFinalizedBlock", "TestUsedWithoutALogNeverExpires", "rec", "TestLifecycleSummaryTable",
		"TestSummaryArgsSetTheRightTimestamps", "recordingDB", "recordingDB.ExecContext", "recordingDB.QueryContext", "countingChain", "countingChain.SettledLogs", "TestAnUnusedLegAsksForNoLogs"}},
	{repo: "iv", source: "pkg/kernel/intents/observe.go", dest: "pkg/kernel/intents/observe.go", decls: []string{"StateCertifying", "ReasonExecutedAfterWindow"}},
	{repo: "iv", source: "pkg/kernel/intents/midnight.go", dest: "pkg/kernel/intents/midnight.go", decls: []string{"ReasonWindowPassed"}},
	{repo: "iv", source: "pkg/chain/strategy/capture_hooks_test.go", dest: "pkg/chain/strategy/capture_hooks_test.go", decls: []string{"hookWait", "TestSettlementObserversAreToldAndCannotBlockOrBreakTheObservation", "TestAgreedReaderRegistry"}},
	{repo: "iv", source: "pkg/database/schema_prepare_test.go", dest: "pkg/database/schema_prepare_test.go", decls: []string{"TestStaticRepositorySQLPreparesAgainstSharedSchema", "freshPreparedSchema", "repositorySQL",
		"repositorySQLStatements", "stringConstants", "foldString", "looksLikeRepositorySQL", "normalizeRepositorySQLTemplate"}},
}
