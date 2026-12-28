package ratelimit

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// Atomic sliding-window log rate limiter in Lua.
var slidingWindowScript = redis.NewScript(`
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
local count = redis.call('ZCARD', key)
if count >= limit then
  return 0
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms + 1000)
return 1
`)

type Limiter struct {
	rdb *redis.Client
}

func New(rdb *redis.Client) *Limiter {
	return &Limiter{rdb: rdb}
}

func (l *Limiter) Allow(ctx context.Context, bucket, subject string, limit int, window time.Duration) (bool, error) {
	if l == nil || l.rdb == nil {
		return true, nil
	}
	key := fmt.Sprintf("rl:%s:%s", bucket, subject)
	nowMs := time.Now().UnixMilli()
	member := strconv.FormatInt(nowMs, 10) + ":" + uuid.NewString()
	res, err := slidingWindowScript.Run(ctx, l.rdb, []string{key}, nowMs, window.Milliseconds(), limit, member).Int()
	if err != nil {
		return false, err
	}
	return res == 1, nil
}
