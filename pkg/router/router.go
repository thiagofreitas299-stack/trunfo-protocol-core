package router

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/guardrails"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/jcs"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/reputation"
)

var (
	ErrNoEligibleProvider = errors.New("router: no eligible provider available")
	ErrGrantExpired       = errors.New("router: signed grant expired")
	ErrInvalidGrant       = errors.New("router: signed grant signature invalid")
)

type ProviderProfile struct {
	ProviderID       string   `json:"provider_id"`
	Name             string   `json:"name"`
	Capabilities     []string `json:"capabilities"`
	BaseCostCents    int64    `json:"base_cost_cents"`
	Healthy          bool     `json:"healthy"`
	Endpoint         string   `json:"endpoint"`
}

type RouteRequest struct {
	TaskID           string   `json:"task_id"`
	TenantID         string   `json:"tenant_id"`
	Capability       string   `json:"capability"`
	InputText        string   `json:"input_text"`
	SchemaDigest     string   `json:"schema_digest"`
	RequiredFields   []string `json:"required_fields,omitempty"`
	MaxCostCents     int64    `json:"max_cost_cents"`
	BypassCache      bool     `json:"bypass_cache,omitempty"`
}

type CandidateRanking struct {
	ProviderID         string  `json:"provider_id"`
	BaseCostCents      int64   `json:"base_cost_cents"`
	WilsonLower95      float64 `json:"wilson_lower_95"`
	RiskAdjustedCost   float64 `json:"risk_adjusted_cost"`
	AvgLatencyMs       float64 `json:"avg_latency_ms"`
	VerifiedSampleSize int64   `json:"verified_sample_size"`
}

type SignedGrantPayload struct {
	GrantID      string `json:"grant_id"`
	TaskID       string `json:"task_id"`
	TenantID     string `json:"tenant_id"`
	ProviderID   string `json:"provider_id"`
	SchemaDigest string `json:"schema_digest"`
	MaxCostCents int64  `json:"max_cost_cents"`
	IssuedAt     string `json:"issued_at"`
	ExpiresAt    string `json:"expires_at"`
}

type SignedGrant struct {
	Payload   SignedGrantPayload `json:"payload"`
	Signature string             `json:"signature"`
}

type RouteResponse struct {
	SelectedProvider string             `json:"selected_provider"`
	Grant            SignedGrant        `json:"grant"`
	Rankings         []CandidateRanking `json:"rankings"`
	CacheHit         bool               `json:"cache_hit"`
	TraceID          string             `json:"trace_id"`
	LatencyMs        float64            `json:"latency_ms"`
}

type EvalResult struct {
	Passed          bool     `json:"passed"`
	SchemaMatched   bool     `json:"schema_matched"`
	MissingFields   []string `json:"missing_fields,omitempty"`
	GuardrailClean  bool     `json:"guardrail_clean"`
	SanitizedOutput string   `json:"sanitized_output"`
}

type cacheEntry struct {
	resp      RouteResponse
	expiresAt time.Time
}

// Router combines Risk-Adjusted Routing, AI Gateway Guardrails, Route/Inference Cache, Evals, and Observability.
type Router struct {
	mu          sync.RWMutex
	rep         *reputation.Engine
	grantPriv   ed25519.PrivateKey
	grantPub    ed25519.PublicKey
	grantTTL    time.Duration
	cacheTTL    time.Duration
	providers   map[string]ProviderProfile
	cache       map[string]cacheEntry

	// Observability counters
	routeRequests   atomic.Int64
	cacheHits       atomic.Int64
	guardrailBlocks atomic.Int64
	evalRuns        atomic.Int64
	evalPasses      atomic.Int64
	totalLatencyUs  atomic.Int64
	grantSeq        atomic.Int64
}

func NewRouter(rep *reputation.Engine, grantPriv ed25519.PrivateKey, grantTTL, cacheTTL time.Duration) *Router {
	if grantTTL <= 0 {
		grantTTL = 5 * time.Minute
	}
	if cacheTTL <= 0 {
		cacheTTL = 30 * time.Second
	}
	return &Router{
		rep:       rep,
		grantPriv: grantPriv,
		grantPub:  grantPriv.Public().(ed25519.PublicKey),
		grantTTL:  grantTTL,
		cacheTTL:  cacheTTL,
		providers: make(map[string]ProviderProfile),
		cache:     make(map[string]cacheEntry),
	}
}

func (r *Router) GrantPublicKey() ed25519.PublicKey {
	return r.grantPub
}

func (r *Router) RegisterProvider(p ProviderProfile) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.providers[p.ProviderID] = p
}

// Route executes Guardrails -> Cache -> Risk-Adjusted Ranking (cost / Wilson_CI95_lower) -> Signed Grant + Schema Pin.
func (r *Router) Route(req RouteRequest) (RouteResponse, error) {
	start := time.Now()
	r.routeRequests.Add(1)

	// 1. AI Gateway Input Guardrails
	if req.InputText != "" {
		if _, err := guardrails.ValidateInput(req.InputText, guardrails.DefaultPolicy()); err != nil {
			r.guardrailBlocks.Add(1)
			return RouteResponse{}, err
		}
	}

	// 2. Check Route/Inference Cache
	cacheKey := r.computeCacheKey(req)
	if !req.BypassCache {
		r.mu.RLock()
		entry, ok := r.cache[cacheKey]
		r.mu.RUnlock()
		if ok && time.Now().Before(entry.expiresAt) {
			r.cacheHits.Add(1)
			resp := entry.resp
			resp.CacheHit = true
			resp.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
			r.totalLatencyUs.Add(time.Since(start).Microseconds())
			return resp, nil
		}
	}

	// 3. Rank eligible providers by cost / Wilson_CI95_lower
	r.mu.RLock()
	candidates := make([]ProviderProfile, 0, len(r.providers))
	for _, p := range r.providers {
		if !p.Healthy {
			continue
		}
		if req.MaxCostCents > 0 && p.BaseCostCents > req.MaxCostCents {
			continue
		}
		if req.Capability != "" && !hasCap(p.Capabilities, req.Capability) {
			continue
		}
		candidates = append(candidates, p)
	}
	r.mu.RUnlock()

	if len(candidates) == 0 {
		return RouteResponse{}, ErrNoEligibleProvider
	}

	rankings := make([]CandidateRanking, 0, len(candidates))
	for _, p := range candidates {
		sc := r.rep.Score(p.ProviderID, false)
		// Floor CI lower bound at 0.05 to avoid division by zero for brand-new cold-start providers
		effLower := math.Max(sc.WilsonLower95, 0.05)
		riskAdj := float64(p.BaseCostCents) / effLower
		rankings = append(rankings, CandidateRanking{
			ProviderID:         p.ProviderID,
			BaseCostCents:      p.BaseCostCents,
			WilsonLower95:      sc.WilsonLower95,
			RiskAdjustedCost:   riskAdj,
			AvgLatencyMs:       sc.AvgLatencyMs,
			VerifiedSampleSize: sc.TotalVerified,
		})
	}

	sort.Slice(rankings, func(i, j int) bool {
		if math.Abs(rankings[i].RiskAdjustedCost-rankings[j].RiskAdjustedCost) > 1e-6 {
			return rankings[i].RiskAdjustedCost < rankings[j].RiskAdjustedCost
		}
		if math.Abs(rankings[i].AvgLatencyMs-rankings[j].AvgLatencyMs) > 1e-6 {
			return rankings[i].AvgLatencyMs < rankings[j].AvgLatencyMs
		}
		return rankings[i].ProviderID < rankings[j].ProviderID
	})

	winner := rankings[0]
	grant, err := r.issueGrant(req, winner.ProviderID)
	if err != nil {
		return RouteResponse{}, err
	}

	elapsedUs := time.Since(start).Microseconds()
	r.totalLatencyUs.Add(elapsedUs)
	traceSum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d", req.TaskID, winner.ProviderID, time.Now().UnixNano())))

	resp := RouteResponse{
		SelectedProvider: winner.ProviderID,
		Grant:            grant,
		Rankings:         rankings,
		CacheHit:         false,
		TraceID:          hex.EncodeToString(traceSum[:8]),
		LatencyMs:        float64(elapsedUs) / 1000.0,
	}

	r.mu.Lock()
	r.cache[cacheKey] = cacheEntry{resp: resp, expiresAt: time.Now().Add(r.cacheTTL)}
	r.mu.Unlock()

	return resp, nil
}

func (r *Router) issueGrant(req RouteRequest, providerID string) (SignedGrant, error) {
	now := time.Now().UTC()
	seq := r.grantSeq.Add(1)
	payload := SignedGrantPayload{
		GrantID:      fmt.Sprintf("grant-%d-%d", now.Unix(), seq),
		TaskID:       req.TaskID,
		TenantID:     req.TenantID,
		ProviderID:   providerID,
		SchemaDigest: req.SchemaDigest,
		MaxCostCents: req.MaxCostCents,
		IssuedAt:     now.Format(time.RFC3339Nano),
		ExpiresAt:    now.Add(r.grantTTL).Format(time.RFC3339Nano),
	}
	canon, err := jcs.Canonicalize(payload)
	if err != nil {
		return SignedGrant{}, err
	}
	sig := ed25519.Sign(r.grantPriv, canon)
	return SignedGrant{
		Payload:   payload,
		Signature: hex.EncodeToString(sig),
	}, nil
}

// VerifyGrant validates a SignedGrant's Ed25519 signature and TTL.
func VerifyGrant(g SignedGrant, grantPub ed25519.PublicKey, now time.Time) error {
	canon, err := jcs.Canonicalize(g.Payload)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(g.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(grantPub, canon, sig) {
		return ErrInvalidGrant
	}
	exp, err := time.Parse(time.RFC3339Nano, g.Payload.ExpiresAt)
	if err != nil || now.After(exp) {
		return ErrGrantExpired
	}
	return nil
}

// EvaluateOutput runs automatic schema adherence + output guardrail sanitization (Evals).
func (r *Router) EvaluateOutput(rawJSON string, requiredFields []string) EvalResult {
	r.evalRuns.Add(1)
	rep, err := guardrails.SanitizeOutput(rawJSON)
	if err != nil {
		return EvalResult{Passed: false, SchemaMatched: false, GuardrailClean: false}
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(rep.Sanitized), &obj); err != nil {
		return EvalResult{
			Passed:          false,
			SchemaMatched:   false,
			GuardrailClean:  len(rep.Violations) == 0,
			SanitizedOutput: rep.Sanitized,
		}
	}
	var missing []string
	for _, f := range requiredFields {
		if _, ok := obj[f]; !ok {
			missing = append(missing, f)
		}
	}
	schemaOK := len(missing) == 0
	passed := schemaOK && rep.Allowed
	if passed {
		r.evalPasses.Add(1)
	}
	return EvalResult{
		Passed:          passed,
		SchemaMatched:   schemaOK,
		MissingFields:   missing,
		GuardrailClean:  len(rep.Violations) == 0,
		SanitizedOutput: rep.Sanitized,
	}
}

// PrometheusMetrics renders Prometheus-compatible observability metrics.
func (r *Router) PrometheusMetrics(merkleTreeSize int, peeringAnchors int64) string {
	reqs := r.routeRequests.Load()
	hits := r.cacheHits.Load()
	blocks := r.guardrailBlocks.Load()
	evals := r.evalRuns.Load()
	passes := r.evalPasses.Load()
	avgLatMs := 0.0
	if reqs > 0 {
		avgLatMs = (float64(r.totalLatencyUs.Load()) / float64(reqs)) / 1000.0
	}
	cacheRatio := 0.0
	if reqs > 0 {
		cacheRatio = float64(hits) / float64(reqs)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# HELP trunfo_route_requests_total Total routing requests processed\n")
	fmt.Fprintf(&b, "# TYPE trunfo_route_requests_total counter\n")
	fmt.Fprintf(&b, "trunfo_route_requests_total %d\n", reqs)
	fmt.Fprintf(&b, "# HELP trunfo_cache_hits_total Total routing cache hits\n")
	fmt.Fprintf(&b, "# TYPE trunfo_cache_hits_total counter\n")
	fmt.Fprintf(&b, "trunfo_cache_hits_total %d\n", hits)
	fmt.Fprintf(&b, "# HELP trunfo_cache_hit_ratio Ratio of cached route responses\n")
	fmt.Fprintf(&b, "# TYPE trunfo_cache_hit_ratio gauge\n")
	fmt.Fprintf(&b, "trunfo_cache_hit_ratio %.4f\n", cacheRatio)
	fmt.Fprintf(&b, "# HELP trunfo_guardrail_blocks_total Input requests blocked by guardrails\n")
	fmt.Fprintf(&b, "# TYPE trunfo_guardrail_blocks_total counter\n")
	fmt.Fprintf(&b, "trunfo_guardrail_blocks_total %d\n", blocks)
	fmt.Fprintf(&b, "# HELP trunfo_eval_runs_total Automatic schema evals executed\n")
	fmt.Fprintf(&b, "# TYPE trunfo_eval_runs_total counter\n")
	fmt.Fprintf(&b, "trunfo_eval_runs_total %d\n", evals)
	fmt.Fprintf(&b, "# HELP trunfo_eval_passes_total Automatic schema evals passed\n")
	fmt.Fprintf(&b, "# TYPE trunfo_eval_passes_total counter\n")
	fmt.Fprintf(&b, "trunfo_eval_passes_total %d\n", passes)
	fmt.Fprintf(&b, "# HELP trunfo_route_latency_ms_avg Average routing latency in milliseconds\n")
	fmt.Fprintf(&b, "# TYPE trunfo_route_latency_ms_avg gauge\n")
	fmt.Fprintf(&b, "trunfo_route_latency_ms_avg %.4f\n", avgLatMs)
	fmt.Fprintf(&b, "# HELP trunfo_merkle_tree_size Current SCITT Merkle log tree size\n")
	fmt.Fprintf(&b, "# TYPE trunfo_merkle_tree_size gauge\n")
	fmt.Fprintf(&b, "trunfo_merkle_tree_size %d\n", merkleTreeSize)
	fmt.Fprintf(&b, "# HELP trunfo_peering_anchors_total External fork STH anchors recorded\n")
	fmt.Fprintf(&b, "# TYPE trunfo_peering_anchors_total counter\n")
	fmt.Fprintf(&b, "trunfo_peering_anchors_total %d\n", peeringAnchors)
	return b.String()
}

func (r *Router) computeCacheKey(req RouteRequest) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", req.TenantID, req.Capability, req.SchemaDigest, req.MaxCostCents)))
	return hex.EncodeToString(sum[:])
}

func hasCap(caps []string, want string) bool {
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}
