package auth

import (
	"testing"
	"time"
)

func TestCapSessionTTLs_StrictlyEnforcesHardExpiry(t *testing.T) {
	now := time.Now()
	hardExp := now.Add(45 * time.Second)
	nextRefresh, nextAccess, ok := capSessionTTLs(now, 30*24*time.Hour, 15*time.Minute, &hardExp, "web")
	if !ok {
		t.Fatal("expected valid remaining window")
	}
	if nextRefresh.After(hardExp) {
		t.Fatalf("refresh expiry %v exceeded hard cap %v", nextRefresh, hardExp)
	}
	if nextAccess > 45*time.Second || nextAccess < 43*time.Second {
		t.Fatalf("expected access TTL capped near 45s, got %v", nextAccess)
	}

	expired := now.Add(-1 * time.Second)
	if _, _, ok := capSessionTTLs(now, 30*24*time.Hour, 15*time.Minute, &expired, "web"); ok {
		t.Fatal("expected expired hard cap to be rejected")
	}
}
