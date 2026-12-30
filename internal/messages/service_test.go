package messages

import (
	"testing"

	stillv1 "github.com/stillapp/still/backend/gen/still/v1"
)

func TestFilterAuthorizedEnvelopes(t *testing.T) {
	devA := "11111111-1111-1111-1111-111111111111"
	devRevoked := "22222222-2222-2222-2222-222222222222"
	devOutsider := "33333333-3333-3333-3333-333333333333"

	memberDevs := map[string]deviceState{
		devA:       {isMember: true, revoked: false},
		devRevoked: {isMember: true, revoked: true},
	}

	// Active + revoked member device => keeps only active.
	got, err := filterAuthorizedEnvelopes([]*stillv1.CiphertextEnvelope{
		{RecipientDeviceId: devA, ProtocolVersion: 1, Ciphertext: []byte("opaque-cipher-1234")},
		{RecipientDeviceId: devRevoked, ProtocolVersion: 1, Ciphertext: []byte("opaque-cipher-5678")},
	}, memberDevs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0].RecipientDeviceId != devA {
		t.Fatalf("expected only devA accepted, got %+v", got)
	}

	// Outsider device => rejected with ErrUnauthorizedDev.
	if _, err := filterAuthorizedEnvelopes([]*stillv1.CiphertextEnvelope{
		{RecipientDeviceId: devOutsider, ProtocolVersion: 1, Ciphertext: []byte("opaque-cipher-9999")},
	}, memberDevs); err != ErrUnauthorizedDev {
		t.Fatalf("expected ErrUnauthorizedDev, got %v", err)
	}

	// Only revoked member device => ErrNoValidEnvelopes.
	if _, err := filterAuthorizedEnvelopes([]*stillv1.CiphertextEnvelope{
		{RecipientDeviceId: devRevoked, ProtocolVersion: 1, Ciphertext: []byte("opaque-cipher-5678")},
	}, memberDevs); err != ErrNoValidEnvelopes {
		t.Fatalf("expected ErrNoValidEnvelopes, got %v", err)
	}

	// Empty ciphertext => error.
	if _, err := filterAuthorizedEnvelopes([]*stillv1.CiphertextEnvelope{
		{RecipientDeviceId: devA, ProtocolVersion: 1, Ciphertext: nil},
	}, memberDevs); err == nil {
		t.Fatal("expected error for empty ciphertext")
	}
}
