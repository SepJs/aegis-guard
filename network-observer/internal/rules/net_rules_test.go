package rules

import (
	"net"
	"testing"
)

func TestAnalyzeDNSDomain(t *testing.T) {
	if r := AnalyzeDNSDomain("api.github.com"); r.IsSuspicious {
		t.Fatalf("expected github.com clean, got %+v", r)
	}
	if r := AnalyzeDNSDomain("update.microsoft.com"); r.IsSuspicious {
		t.Fatalf("expected microsoft.com clean, got %+v", r)
	}
	if r := AnalyzeDNSDomain("xq7k9z2m4p8v1b3n5c.example.org"); !r.IsSuspicious || r.Kind != "dga" {
		t.Fatalf("expected DGA detection, got %+v", r)
	}
	tunnel := "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6.c2.example.net"
	if r := AnalyzeDNSDomain(tunnel); !r.IsSuspicious || r.Kind != "tunnel" {
		t.Fatalf("expected tunnel detection, got %+v", r)
	}
}

func TestBeaconTrackerJitter(t *testing.T) {
	bt := newBeaconTracker()
	base := int64(1_700_000_000_000)
	periodic := []int64{0, 30_000, 60_500, 90_200, 120_800, 150_400, 180_100}
	isBeacon := false
	for _, d := range periodic {
		isBeacon, _, _ = bt.observe("agent:1:198.51.100.10:443", base+d)
	}
	if !isBeacon {
		t.Fatalf("expected periodic callback to be flagged as beacon")
	}

	random := []int64{0, 2_000, 45_000, 47_000, 180_000, 181_500, 240_000}
	isBeacon = false
	for _, d := range random {
		isBeacon, _, _ = bt.observe("browser:2:203.0.113.5:443", base+d)
	}
	if isBeacon {
		t.Fatalf("expected irregular traffic not to trigger beacon alert")
	}
}

func TestEvaluateC2AndLoopback(t *testing.T) {
	eng := New()
	if a := eng.Evaluate(&ConnInfo{PID: 10, Process: "curl", RemoteIP: net.ParseIP("127.0.0.1"), RemotePort: 4444}); a != nil {
		t.Fatalf("loopback must never trigger alert, got %+v", a)
	}
	a := eng.Evaluate(&ConnInfo{PID: 20, Process: "worker", RemoteIP: net.ParseIP("198.51.100.77"), RemotePort: 50050})
	if a == nil || a.Rule != "NET-001" {
		t.Fatalf("expected NET-001 on Cobalt Strike port 50050, got %+v", a)
	}
}
