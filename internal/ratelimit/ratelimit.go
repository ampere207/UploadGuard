// Package ratelimit implements Redis token buckets per tenant and per API key
// (spec §8.1): requests per minute and bytes per minute. The bucket update is one
// atomic Lua script using the Redis server clock. Redis errors fail closed.
//
// Handles untrusted input: no.
package ratelimit

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// script: KEYS[1]=bucket; ARGV: capacity, refill per ms, cost. Returns {allowed, ms
// until enough tokens}.
var script = redis.NewScript(`
local cap = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local b = redis.call('HMGET', KEYS[1], 'tokens', 'ts')
local tokens = tonumber(b[1]) or cap
local ts = tonumber(b[2]) or now
tokens = math.min(cap, tokens + math.max(0, now - ts) * rate)
local ok = 0
local wait = 0
if tokens >= cost then
  tokens = tokens - cost
  ok = 1
else
  wait = math.ceil((cost - tokens) / rate)
end
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'ts', now)
redis.call('PEXPIRE', KEYS[1], math.ceil(cap / rate) + 1000)
return {ok, wait}
`)

// Limiter checks buckets.
type Limiter struct{ rdb *redis.Client }

// New creates a limiter.
func New(rdb *redis.Client) *Limiter { return &Limiter{rdb: rdb} }

// Allow takes cost tokens from the bucket key (capacity perMinute, refilled
// continuously). It returns whether the request may proceed and, if not, how long to
// wait. A Redis failure returns an error: callers must reject (fail closed).
func (l *Limiter) Allow(ctx context.Context, key string, perMinute, cost int64) (bool, time.Duration, error) {
	if perMinute <= 0 || cost <= 0 {
		return false, 0, fmt.Errorf("ratelimit: invalid limit")
	}
	if cost > perMinute {
		return false, time.Minute, nil // can never fit
	}
	rate := float64(perMinute) / 60000.0
	res, err := script.Run(ctx, l.rdb, []string{"ug:rl:" + key},
		perMinute, strconv.FormatFloat(rate, 'f', -1, 64), cost).Int64Slice()
	if err != nil || len(res) != 2 {
		return false, 0, fmt.Errorf("ratelimit: %w", err)
	}
	return res[0] == 1, time.Duration(res[1]) * time.Millisecond, nil
}
