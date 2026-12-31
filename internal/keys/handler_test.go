package keys

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestParseDeviceIDFilter(t *testing.T) {
	id1 := uuid.NewString()
	id2 := uuid.NewString()

	ids, code, _ := parseDeviceIDFilter("")
	if code != "" || len(ids) != 0 {
		t.Fatalf("expected empty filter, got ids=%v code=%q", ids, code)
	}

	ids, code, _ = parseDeviceIDFilter(" " + id1 + " , ," + id2 + "," + id1 + " ")
	if code != "" {
		t.Fatalf("unexpected error code: %s", code)
	}
	if len(ids) != 2 || ids[0] != id1 || ids[1] != id2 {
		t.Fatalf("expected deduplicated [%s %s], got %v", id1, id2, ids)
	}

	_, code, _ = parseDeviceIDFilter(id1 + ",not-a-uuid")
	if code != "bad_device_id" {
		t.Fatalf("expected bad_device_id, got %q", code)
	}

	many := make([]string, maxDeviceIDFilter+1)
	for i := range many {
		many[i] = uuid.NewString()
	}
	_, code, _ = parseDeviceIDFilter(strings.Join(many, ","))
	if code != "too_many_device_ids" {
		t.Fatalf("expected too_many_device_ids, got %q", code)
	}
}
