package reputation

import (
	"fmt"
	"testing"
)

func TestWilsonPrecisionImprovesWithForkVolumeAndKAnonymity(t *testing.T) {
	eng := NewEngine(50)

	// Record 10 observations from only 5 orgs -> public score MUST be privacy-suppressed
	for i := 0; i < 10; i++ {
		eng.Record(Observation{
			ProviderID:  "prov-alpha",
			OrgID:       fmt.Sprintf("org-%d", i%5),
			Success:     i != 0,
			LatencyMs:   120,
			CostCents:   10,
			ReceiptHash: fmt.Sprintf("h-init-%d", i),
		})
	}
	pubSuppressed := eng.Score("prov-alpha", true)
	if !pubSuppressed.PrivacySuppressed {
		t.Fatalf("expected PrivacySuppressed=true when distinct orgs (%d) < 50", pubSuppressed.DistinctOrgs)
	}
	rawBefore := eng.Score("prov-alpha", false)

	// Now 55 distinct orgs (via external forks) anchor 500 more verified receipts at 92% success
	for i := 0; i < 55; i++ {
		eng.RecordBatch("prov-alpha", fmt.Sprintf("fork-org-%d", i), "peer-ext", 10, 9, 1000, 100)
	}
	pubAfter := eng.Score("prov-alpha", true)
	if pubAfter.PrivacySuppressed {
		t.Fatalf("expected PrivacySuppressed=false once distinct orgs >= 50, got %d", pubAfter.DistinctOrgs)
	}
	if pubAfter.HalfWidth95 >= rawBefore.HalfWidth95 {
		t.Fatalf("expected 95%% CI half-width to shrink as n grows: before=%.4f after=%.4f", rawBefore.HalfWidth95, pubAfter.HalfWidth95)
	}

	snap, err := eng.Snapshot(true)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.SumMerkleRoot == "" || snap.GlobalTotalN != 560 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
}
