package reputation

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/jcs"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/merkle"
)

// WilsonZ95 is the two-sided 95% confidence z-score.
const WilsonZ95 = 1.959963984540054

// Observation represents a single verified receipt outcome recorded for a provider.
type Observation struct {
	ProviderID  string
	OrgID       string
	Success     bool
	LatencyMs   int64
	CostCents   int64
	ReceiptHash string
	SourcePeer  string // "core" or external fork peer ID
}

// ProviderScore is the statistical reputation view of a provider.
type ProviderScore struct {
	ProviderID        string  `json:"provider_id"`
	TotalVerified     int64   `json:"total_verified"`
	SuccessCount      int64   `json:"success_count"`
	DistinctOrgs      int     `json:"distinct_orgs"`
	EmpiricalRate     float64 `json:"empirical_rate"`
	WilsonLower95     float64 `json:"wilson_lower_95"`
	WilsonUpper95     float64 `json:"wilson_upper_95"`
	HalfWidth95       float64 `json:"half_width_95"`
	AvgLatencyMs      float64 `json:"avg_latency_ms"`
	AvgCostCents      float64 `json:"avg_cost_cents"`
	PrivacySuppressed bool    `json:"privacy_suppressed"`
	KAnonymityMin     int     `json:"k_anonymity_min"`
}

// EpochSnapshot commits all provider buckets into a Sparse Sum-Merkle Root.
type EpochSnapshot struct {
	EpochID        int64           `json:"epoch_id"`
	Timestamp      string          `json:"timestamp"`
	SumMerkleRoot  string          `json:"sum_merkle_root"`
	GlobalTotalN   int64           `json:"global_total_n"`
	KAnonymityMin  int             `json:"k_anonymity_min"`
	PublicScores   []ProviderScore `json:"public_scores"`
}

type bucket struct {
	providerID  string
	total       int64
	successes   int64
	sumLatency  int64
	sumCost     int64
	orgs        map[string]struct{}
	peers       map[string]int64
}

// Engine implements Tree 2: Sparse Sum-Merkle Fork-Positive Reputation Engine.
type Engine struct {
	mu            sync.RWMutex
	kAnonymityMin int
	epochID       int64
	buckets       map[string]*bucket
	seenReceipts  map[string]struct{}
}

// NewEngine creates a reputation engine with k-anonymity guard (default 50 if <= 0).
func NewEngine(kAnonymityMin int) *Engine {
	if kAnonymityMin <= 0 {
		kAnonymityMin = 50
	}
	return &Engine{
		kAnonymityMin: kAnonymityMin,
		epochID:       1,
		buckets:       make(map[string]*bucket),
		seenReceipts:  make(map[string]struct{}),
	}
}

func (e *Engine) KAnonymityMin() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.kAnonymityMin
}

// Record ingests a verified receipt observation, deduplicating by receipt hash.
func (e *Engine) Record(obs Observation) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	if obs.ReceiptHash != "" {
		if _, dup := e.seenReceipts[obs.ReceiptHash]; dup {
			return false
		}
		e.seenReceipts[obs.ReceiptHash] = struct{}{}
	}
	b := e.getOrCreateLocked(obs.ProviderID)
	b.total++
	if obs.Success {
		b.successes++
	}
	b.sumLatency += obs.LatencyMs
	b.sumCost += obs.CostCents
	if obs.OrgID != "" {
		b.orgs[obs.OrgID] = struct{}{}
	}
	src := obs.SourcePeer
	if src == "" {
		src = "core"
	}
	b.peers[src]++
	return true
}

// RecordBatch ingests an anonymized epoch tally from an external fork peer.
func (e *Engine) RecordBatch(providerID, orgID, sourcePeer string, total, successes, sumLatencyMs, sumCostCents int64) {
	if total <= 0 || successes < 0 || successes > total {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	b := e.getOrCreateLocked(providerID)
	b.total += total
	b.successes += successes
	b.sumLatency += sumLatencyMs
	b.sumCost += sumCostCents
	if orgID != "" {
		b.orgs[orgID] = struct{}{}
	}
	if sourcePeer == "" {
		sourcePeer = "external-peer"
	}
	b.peers[sourcePeer] += total
}

func (e *Engine) getOrCreateLocked(providerID string) *bucket {
	b, ok := e.buckets[providerID]
	if !ok {
		b = &bucket{
			providerID: providerID,
			orgs:       make(map[string]struct{}),
			peers:      make(map[string]int64),
		}
		e.buckets[providerID] = b
	}
	return b
}

// WilsonCI95 computes the Wilson score 95% confidence interval for p = successes/n.
// Half-width shrinks proportionally to 1/sqrt(n) as volume from core and forks grows.
func WilsonCI95(successes, n int64) (lower, upper, halfWidth float64) {
	if n <= 0 {
		return 0, 1, 0.5
	}
	nf := float64(n)
	p := float64(successes) / nf
	z := WilsonZ95
	z2 := z * z
	denom := 1.0 + z2/nf
	center := (p + z2/(2.0*nf)) / denom
	margin := (z * math.Sqrt((p*(1.0-p)+z2/(4.0*nf))/nf)) / denom
	lower = math.Max(0.0, center-margin)
	upper = math.Min(1.0, center+margin)
	return lower, upper, (upper - lower) / 2.0
}

// Score returns the statistical score for a provider.
// If enforcePrivacy is true and distinct orgs < kAnonymityMin, sensitive counts are suppressed.
func (e *Engine) Score(providerID string, enforcePrivacy bool) ProviderScore {
	e.mu.RLock()
	defer e.mu.RUnlock()
	b, ok := e.buckets[providerID]
	if !ok {
		return ProviderScore{
			ProviderID:        providerID,
			WilsonLower95:     0,
			WilsonUpper95:     1,
			HalfWidth95:       0.5,
			PrivacySuppressed: enforcePrivacy,
			KAnonymityMin:     e.kAnonymityMin,
		}
	}
	return e.buildScoreLocked(b, enforcePrivacy)
}

func (e *Engine) buildScoreLocked(b *bucket, enforcePrivacy bool) ProviderScore {
	distinctOrgs := len(b.orgs)
	if enforcePrivacy && distinctOrgs < e.kAnonymityMin {
		return ProviderScore{
			ProviderID:        b.providerID,
			DistinctOrgs:      distinctOrgs,
			PrivacySuppressed: true,
			KAnonymityMin:     e.kAnonymityMin,
		}
	}
	lower, upper, hw := WilsonCI95(b.successes, b.total)
	rate := 0.0
	avgLat := 0.0
	avgCost := 0.0
	if b.total > 0 {
		rate = float64(b.successes) / float64(b.total)
		avgLat = float64(b.sumLatency) / float64(b.total)
		avgCost = float64(b.sumCost) / float64(b.total)
	}
	return ProviderScore{
		ProviderID:        b.providerID,
		TotalVerified:     b.total,
		SuccessCount:      b.successes,
		DistinctOrgs:      distinctOrgs,
		EmpiricalRate:     rate,
		WilsonLower95:     lower,
		WilsonUpper95:     upper,
		HalfWidth95:       hw,
		AvgLatencyMs:      avgLat,
		AvgCostCents:      avgCost,
		PrivacySuppressed: false,
		KAnonymityMin:     e.kAnonymityMin,
	}
}

// Snapshot computes the Sparse Sum-Merkle Root across all provider buckets and advances the micro-epoch.
func (e *Engine) Snapshot(enforcePrivacy bool) (EpochSnapshot, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	ids := make([]string, 0, len(e.buckets))
	for id := range e.buckets {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	leaves := make([][32]byte, 0, len(ids))
	scores := make([]ProviderScore, 0, len(ids))
	var globalN int64

	for _, id := range ids {
		b := e.buckets[id]
		globalN += b.total
		scores = append(scores, e.buildScoreLocked(b, enforcePrivacy))

		// Commit sparse sum-merkle leaf with provider totals (without raw org IDs)
		orgSaltHash := sha256.Sum256([]byte(fmt.Sprintf("orgs:%s:%d", id, len(b.orgs))))
		leafDoc, err := jcs.Canonicalize(map[string]any{
			"provider_id":   id,
			"total":         b.total,
			"successes":     b.successes,
			"sum_latency":   b.sumLatency,
			"sum_cost":      b.sumCost,
			"org_count_tag": hex.EncodeToString(orgSaltHash[:8]),
		})
		if err != nil {
			return EpochSnapshot{}, err
		}
		leaves = append(leaves, merkle.HashLeaf(leafDoc))
	}

	root := merkle.ComputeRoot(leaves)
	snap := EpochSnapshot{
		EpochID:       e.epochID,
		Timestamp:     time.Now().UTC().Format(time.RFC3339Nano),
		SumMerkleRoot: merkle.Hex32(root),
		GlobalTotalN:  globalN,
		KAnonymityMin: e.kAnonymityMin,
		PublicScores:  scores,
	}
	e.epochID++
	return snap, nil
}
