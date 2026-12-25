package merkle

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"sync"
	"time"

	"github.com/thiagofreitas299-stack/trunfo-protocol-core/pkg/jcs"
)

var (
	ErrOutOfRange       = errors.New("merkle: index or size out of range")
	ErrInvalidProof     = errors.New("merkle: proof verification failed")
	ErrInvalidSignature = errors.New("merkle: signature verification failed")
	ErrQuorumNotMet     = errors.New("merkle: witness quorum not met")
)

// RFC 6962 / RFC 9162 domain-separated hashing (0x00 leaf, 0x01 interior node).
func HashLeaf(data []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func HashNode(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func EmptyRoot() [32]byte {
	return sha256.Sum256(nil)
}

func Hex32(h [32]byte) string {
	return hex.EncodeToString(h[:])
}

func ParseHex32(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("merkle: invalid 32-byte hex %q", s)
	}
	copy(out[:], b)
	return out, nil
}

func largestPowerOf2LessThan(n int) int {
	if n <= 1 {
		return 0
	}
	return 1 << (bits.Len(uint(n-1)) - 1)
}

func ComputeRoot(leaves [][32]byte) [32]byte {
	n := len(leaves)
	if n == 0 {
		return EmptyRoot()
	}
	if n == 1 {
		return leaves[0]
	}
	k := largestPowerOf2LessThan(n)
	return HashNode(ComputeRoot(leaves[:k]), ComputeRoot(leaves[k:]))
}

// InclusionProof represents an RFC 6962 inclusion proof for a leaf.
type InclusionProof struct {
	LeafIndex int      `json:"leaf_index"`
	TreeSize  int      `json:"tree_size"`
	LeafHash  string   `json:"leaf_hash"`
	RootHash  string   `json:"root_hash"`
	Hashes    []string `json:"hashes"`
}

// ConsistencyProof represents an RFC 6962 consistency proof between two tree sizes.
type ConsistencyProof struct {
	FirstSize  int      `json:"first_size"`
	SecondSize int      `json:"second_size"`
	FirstRoot  string   `json:"first_root"`
	SecondRoot string   `json:"second_root"`
	Hashes     []string `json:"hashes"`
}

// WitnessCosignature is an independent witness signature over an STH payload.
type WitnessCosignature struct {
	WitnessID string `json:"witness_id"`
	Timestamp string `json:"timestamp"`
	Signature string `json:"signature"`
}

// STHPayload is the canonical body signed by the log operator and witnesses.
type STHPayload struct {
	LogID        string `json:"log_id"`
	TreeSize     int    `json:"tree_size"`
	RootHash     string `json:"root_hash"`
	PrevRootHash string `json:"prev_root_hash"`
	Timestamp    string `json:"timestamp"`
}

// SignedTreeHead is the Ed25519-signed log head with optional witness quorum co-signatures.
type SignedTreeHead struct {
	Payload       STHPayload           `json:"payload"`
	Signature     string               `json:"signature"`
	WitnessCosigs []WitnessCosignature `json:"witness_cosigs,omitempty"`
}

// Entry represents a single append-only record in Tree 1.
type Entry struct {
	Index      int    `json:"index"`
	EntryType  string `json:"entry_type"` // receipt | peer_anchor | revocation
	PrevHash   string `json:"prev_hash"`
	PayloadHex string `json:"payload_sha256"`
	LeafHash   string `json:"leaf_hash"`
	Timestamp  string `json:"timestamp"`
	TargetID   string `json:"target_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Actor      string `json:"actor,omitempty"`
}

// Log is a thread-safe RFC 6962 append-only SCITT log with Ed25519 STHs and revocations.
type Log struct {
	mu           sync.RWMutex
	logID        string
	privKey      ed25519.PrivateKey
	pubKey       ed25519.PublicKey
	entries      []Entry
	leaves       [][32]byte
	prevRootHash string
	revoked      map[string]Entry
}

func NewLog(logID string, privKey ed25519.PrivateKey) *Log {
	pub := privKey.Public().(ed25519.PublicKey)
	return &Log{
		logID:        logID,
		privKey:      privKey,
		pubKey:       pub,
		prevRootHash: Hex32(EmptyRoot()),
		revoked:      make(map[string]Entry),
	}
}

func (l *Log) LogID() string { return l.logID }
func (l *Log) PublicKey() ed25519.PublicKey { return l.pubKey }

func (l *Log) Size() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.leaves)
}

func (l *Log) Append(entryType string, payload []byte) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.appendLocked(entryType, payload, "", "", "")
}

// AppendRevocation records a revocation without deleting or mutating any previous entry.
func (l *Log) AppendRevocation(targetReceiptID, reason, actor string) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	doc, err := jcs.Canonicalize(map[string]any{
		"type":      "revocation",
		"target_id": targetReceiptID,
		"reason":    reason,
		"actor":     actor,
		"at":        time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return Entry{}, err
	}
	entry, err := l.appendLocked("revocation", doc, targetReceiptID, reason, actor)
	if err != nil {
		return Entry{}, err
	}
	l.revoked[targetReceiptID] = entry
	return entry, nil
}

func (l *Log) IsRevoked(receiptID string) (bool, Entry) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	e, ok := l.revoked[receiptID]
	return ok, e
}

func (l *Log) appendLocked(entryType string, payload []byte, targetID, reason, actor string) (Entry, error) {
	prevHash := Hex32(EmptyRoot())
	if len(l.entries) > 0 {
		prevHash = l.entries[len(l.entries)-1].LeafHash
	}
	if len(l.leaves) > 0 {
		l.prevRootHash = Hex32(ComputeRoot(l.leaves))
	}
	payloadDigest := sha256.Sum256(payload)
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	envelope, err := jcs.Canonicalize(map[string]any{
		"index":          len(l.entries),
		"entry_type":     entryType,
		"prev_hash":      prevHash,
		"payload_sha256": Hex32(payloadDigest),
		"timestamp":      ts,
	})
	if err != nil {
		return Entry{}, err
	}
	leafHash := HashLeaf(envelope)
	entry := Entry{
		Index:      len(l.entries),
		EntryType:  entryType,
		PrevHash:   prevHash,
		PayloadHex: Hex32(payloadDigest),
		LeafHash:   Hex32(leafHash),
		Timestamp:  ts,
		TargetID:   targetID,
		Reason:     reason,
		Actor:      actor,
	}
	l.entries = append(l.entries, entry)
	l.leaves = append(l.leaves, leafHash)
	return entry, nil
}

func (l *Log) SignedTreeHead() (SignedTreeHead, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	root := ComputeRoot(l.leaves)
	payload := STHPayload{
		LogID:        l.logID,
		TreeSize:     len(l.leaves),
		RootHash:     Hex32(root),
		PrevRootHash: l.prevRootHash,
		Timestamp:    time.Now().UTC().Format(time.RFC3339Nano),
	}
	canon, err := jcs.Canonicalize(payload)
	if err != nil {
		return SignedTreeHead{}, err
	}
	sig := ed25519.Sign(l.privKey, canon)
	return SignedTreeHead{
		Payload:   payload,
		Signature: hex.EncodeToString(sig),
	}, nil
}

func VerifySTH(sth SignedTreeHead, pubKey ed25519.PublicKey) error {
	canon, err := jcs.Canonicalize(sth.Payload)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(sth.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	if !ed25519.Verify(pubKey, canon, sig) {
		return ErrInvalidSignature
	}
	return nil
}

func CosignSTH(sth *SignedTreeHead, witnessID string, witnessPriv ed25519.PrivateKey) error {
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	msg, err := jcs.Canonicalize(map[string]any{
		"witness_id": witnessID,
		"timestamp":  ts,
		"sth":        sth.Payload,
	})
	if err != nil {
		return err
	}
	sig := ed25519.Sign(witnessPriv, msg)
	sth.WitnessCosigs = append(sth.WitnessCosigs, WitnessCosignature{
		WitnessID: witnessID,
		Timestamp: ts,
		Signature: hex.EncodeToString(sig),
	})
	return nil
}

// VerifyWitnessQuorum verifies that at least k distinct trusted witnesses signed the STH.
func VerifyWitnessQuorum(sth SignedTreeHead, trusted map[string]ed25519.PublicKey, k int) error {
	seen := make(map[string]bool)
	valid := 0
	for _, cosig := range sth.WitnessCosigs {
		if seen[cosig.WitnessID] {
			continue
		}
		pub, ok := trusted[cosig.WitnessID]
		if !ok {
			continue
		}
		msg, err := jcs.Canonicalize(map[string]any{
			"witness_id": cosig.WitnessID,
			"timestamp":  cosig.Timestamp,
			"sth":        sth.Payload,
		})
		if err != nil {
			continue
		}
		sig, err := hex.DecodeString(cosig.Signature)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, msg, sig) {
			seen[cosig.WitnessID] = true
			valid++
		}
	}
	if valid < k {
		return fmt.Errorf("%w: got %d valid witnesses, need %d", ErrQuorumNotMet, valid, k)
	}
	return nil
}

func (l *Log) InclusionProof(index int) (InclusionProof, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	n := len(l.leaves)
	if index < 0 || index >= n {
		return InclusionProof{}, ErrOutOfRange
	}
	path := inclusionPath(l.leaves, index)
	hashes := make([]string, len(path))
	for i, h := range path {
		hashes[i] = Hex32(h)
	}
	return InclusionProof{
		LeafIndex: index,
		TreeSize:  n,
		LeafHash:  Hex32(l.leaves[index]),
		RootHash:  Hex32(ComputeRoot(l.leaves)),
		Hashes:    hashes,
	}, nil
}

func inclusionPath(leaves [][32]byte, m int) [][32]byte {
	n := len(leaves)
	if n <= 1 {
		return nil
	}
	k := largestPowerOf2LessThan(n)
	if m < k {
		p := inclusionPath(leaves[:k], m)
		return append(p, ComputeRoot(leaves[k:]))
	}
	p := inclusionPath(leaves[k:], m-k)
	return append(p, ComputeRoot(leaves[:k]))
}

// VerifyInclusionProof verifies an RFC 6962 inclusion proof.
func VerifyInclusionProof(p InclusionProof) error {
	if p.TreeSize <= 0 || p.LeafIndex < 0 || p.LeafIndex >= p.TreeSize {
		return ErrOutOfRange
	}
	leaf, err := ParseHex32(p.LeafHash)
	if err != nil {
		return err
	}
	root, err := ParseHex32(p.RootHash)
	if err != nil {
		return err
	}
	fn := p.LeafIndex
	sn := p.TreeSize - 1
	r := leaf
	for _, hs := range p.Hashes {
		sibling, err := ParseHex32(hs)
		if err != nil {
			return err
		}
		if sn == 0 {
			return ErrInvalidProof
		}
		if fn&1 == 1 || fn == sn {
			r = HashNode(sibling, r)
			for fn > 0 && fn&1 == 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = HashNode(r, sibling)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || r != root {
		return ErrInvalidProof
	}
	return nil
}

func (l *Log) ConsistencyProof(firstSize, secondSize int) (ConsistencyProof, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if firstSize <= 0 || firstSize > secondSize || secondSize > len(l.leaves) {
		return ConsistencyProof{}, ErrOutOfRange
	}
	firstRoot := ComputeRoot(l.leaves[:firstSize])
	secondRoot := ComputeRoot(l.leaves[:secondSize])
	var path [][32]byte
	if firstSize != secondSize {
		path = consistencySubproof(firstSize, l.leaves[:secondSize], true)
	}
	hashes := make([]string, len(path))
	for i, h := range path {
		hashes[i] = Hex32(h)
	}
	return ConsistencyProof{
		FirstSize:  firstSize,
		SecondSize: secondSize,
		FirstRoot:  Hex32(firstRoot),
		SecondRoot: Hex32(secondRoot),
		Hashes:     hashes,
	}, nil
}

func consistencySubproof(m int, leaves [][32]byte, complete bool) [][32]byte {
	n := len(leaves)
	if m == n {
		if complete {
			return nil
		}
		return [][32]byte{ComputeRoot(leaves)}
	}
	k := largestPowerOf2LessThan(n)
	if m <= k {
		p := consistencySubproof(m, leaves[:k], complete)
		return append(p, ComputeRoot(leaves[k:]))
	}
	p := consistencySubproof(m-k, leaves[k:], false)
	return append(p, ComputeRoot(leaves[:k]))
}

// VerifyConsistencyProof verifies an RFC 6962 consistency proof between two tree heads.
func VerifyConsistencyProof(p ConsistencyProof) error {
	if p.FirstSize <= 0 || p.FirstSize > p.SecondSize {
		return ErrOutOfRange
	}
	firstRoot, err := ParseHex32(p.FirstRoot)
	if err != nil {
		return err
	}
	secondRoot, err := ParseHex32(p.SecondRoot)
	if err != nil {
		return err
	}
	if p.FirstSize == p.SecondSize {
		if len(p.Hashes) == 0 && firstRoot == secondRoot {
			return nil
		}
		return ErrInvalidProof
	}
	if len(p.Hashes) == 0 {
		return ErrInvalidProof
	}
	proof := make([][32]byte, len(p.Hashes))
	for i, hs := range p.Hashes {
		h, err := ParseHex32(hs)
		if err != nil {
			return err
		}
		proof[i] = h
	}

	fn := p.FirstSize - 1
	sn := p.SecondSize - 1
	if isPowerOf2(p.FirstSize) {
		proof = append([][32]byte{firstRoot}, proof...)
	}
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr := proof[0]
	sr := proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return ErrInvalidProof
		}
		if fn&1 == 1 || fn == sn {
			fr = HashNode(c, fr)
			sr = HashNode(c, sr)
			for fn > 0 && fn&1 == 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = HashNode(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || fr != firstRoot || sr != secondRoot {
		return ErrInvalidProof
	}
	return nil
}

func isPowerOf2(n int) bool {
	return n > 0 && (n&(n-1)) == 0
}
