package conversations

import "testing"

func TestDMPairKeyIsCanonical(t *testing.T) {
	k1 := DMPairKey("b2222222-2222-2222-2222-222222222222", "a1111111-1111-1111-1111-111111111111")
	k2 := DMPairKey("a1111111-1111-1111-1111-111111111111", "b2222222-2222-2222-2222-222222222222")
	if k1 != k2 {
		t.Fatalf("expected symmetric key: %q vs %q", k1, k2)
	}
	if len(ValidThemes) != 20 {
		t.Fatalf("expected 20 Instagram-inspired themes, got %d", len(ValidThemes))
	}
}
