package nodehttp

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/clearing"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/merkle"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/peering"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/receipt"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/reputation"
	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/router"
)

type Server struct {
	Log         *merkle.Log
	Rep         *reputation.Engine
	Peering     *peering.Coordinator
	Router      *router.Router
	Clearing    *clearing.Facilitator
	EnforceK    bool

	mu          sync.RWMutex
	trustedKeys map[string]ed25519.PublicKey
}

func NewServer(log *merkle.Log, rep *reputation.Engine, peer *peering.Coordinator, rt *router.Router, clr *clearing.Facilitator, enforceK bool) *Server {
	return &Server{
		Log:         log,
		Rep:         rep,
		Peering:     peer,
		Router:      rt,
		Clearing:    clr,
		EnforceK:    enforceK,
		trustedKeys: make(map[string]ed25519.PublicKey),
	}
}

func (s *Server) RegisterTrustedKey(keyID string, pub ed25519.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trustedKeys[keyID] = pub
}

func (s *Server) lookupKey(keyID string) (ed25519.PublicKey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, ok := s.trustedKeys[keyID]
	return k, ok
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/v1/merkle/sth", s.handleSTH)
	mux.HandleFunc("/v1/peering/anchor", s.handlePeerAnchor)
	mux.HandleFunc("/v1/route", s.handleRoute)
	mux.HandleFunc("/v1/reputation", s.handleReputation)
	mux.HandleFunc("/v1/clearing/verify", s.handleClearingVerify)
	mux.HandleFunc("/v1/clearing/settle", s.handleClearingSettle)
	mux.HandleFunc("/metrics", s.handleMetrics)
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"log_id":          s.Log.LogID(),
		"merkle_size":     s.Log.Size(),
		"peering_anchors": s.Peering.AnchorCount(),
		"clearing_mode":   "dry_run",
		"real_money":      false,
	})
}

func (s *Server) handleSTH(w http.ResponseWriter, r *http.Request) {
	sth, err := s.Log.SignedTreeHead()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, sth)
}

func (s *Server) handlePeerAnchor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req peering.AnchorRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	resp, err := s.Peering.ProcessAnchor(req, s.EnforceK)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req router.RouteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	resp, err := s.Router.Route(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleReputation(w http.ResponseWriter, r *http.Request) {
	snap, err := s.Rep.Snapshot(s.EnforceK)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleClearingVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req clearing.VerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	intent, err := s.Clearing.Verify(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, intent)
}

type settleHTTPRequest struct {
	IntentID       string                   `json:"intent_id"`
	Receipt        receipt.BilateralReceipt `json:"receipt"`
	AgentPubHex    string                   `json:"agent_pub_hex,omitempty"`
	ProviderPubHex string                   `json:"provider_pub_hex,omitempty"`
}

func (s *Server) handleClearingSettle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req settleHTTPRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	agentPub, ok := s.lookupKey(req.Receipt.AgentKeyID)
	if !ok && req.AgentPubHex != "" {
		if b, err := hex.DecodeString(req.AgentPubHex); err == nil && len(b) == ed25519.PublicKeySize {
			agentPub = ed25519.PublicKey(b)
		}
	}
	providerPub, ok := s.lookupKey(req.Receipt.ProviderKeyID)
	if !ok && req.ProviderPubHex != "" {
		if b, err := hex.DecodeString(req.ProviderPubHex); err == nil && len(b) == ed25519.PublicKeySize {
			providerPub = ed25519.PublicKey(b)
		}
	}
	if len(agentPub) != ed25519.PublicKeySize || len(providerPub) != ed25519.PublicKeySize {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown agent or provider public key"})
		return
	}
	rec, err := s.Clearing.Settle(clearing.SettleRequest{
		IntentID:    req.IntentID,
		Receipt:     req.Receipt,
		AgentPub:    agentPub,
		ProviderPub: providerPub,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(s.Router.PrometheusMetrics(s.Log.Size(), s.Peering.AnchorCount())))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
