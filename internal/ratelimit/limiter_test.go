package ratelimit

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestSlidingWindowLimiterEnforcesBudget(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	lim := New(rdb)
	for i := 0; i < 3; i++ {
		ok, err := lim.Allow(t.Context(), "login", "127.0.0.1", 3, time.Minute)
		if err != nil || !ok {
			t.Fatalf("attempt %d should pass: ok=%v err=%v", i, ok, err)
		}
	}
	ok, err := lim.Allow(t.Context(), "login", "127.0.0.1", 3, time.Minute)
	if err != nil || ok {
		t.Fatalf("4th attempt should be blocked: ok=%v err=%v", ok, err)
	}
	// Separate subject unaffected.
	ok, err = lim.Allow(t.Context(), "login", "10.0.0.2", 3, time.Minute)
	if err != nil || !ok {
		t.Fatalf("other IP should pass: ok=%v err=%v", ok, err)
	}
}
