// Package queue implements job dispatch on Redis Streams (spec §8.3): a consumer
// group, XAUTOCLAIM for jobs whose consumer died, a delivery cap with a dead-letter
// stream, completion pub/sub for synchronous waiters, and the self-test status key
// that ug-api's /readyz reads.
//
// Handles untrusted input: no (payloads are job messages built by trusted components).
package queue

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// Redis names.
const (
	Stream      = "ug:jobs"
	Group       = "ug-workers"
	DeadLetter  = "ug:jobs:dead"
	SelfTestKey = "ug:selftest"
	S3Events    = "ug:s3events" // MinIO notify_redis (access format) list
	donePrefix  = "ug:done:"
	maxLen      = 100_000
)

// MaxDeliveries is how often a message may be delivered before it is dead-lettered.
const MaxDeliveries = 3

// Message is one job delivery.
type Message struct {
	ID         string
	Payload    []byte
	Deliveries int64
}

// Queue wraps a Redis client for one consumer.
type Queue struct {
	rdb      *redis.Client
	consumer string
	minIdle  time.Duration
}

// New returns a queue for consumer (unique per orchestrator process).
func New(rdb *redis.Client, consumer string) *Queue {
	return &Queue{rdb: rdb, consumer: consumer, minIdle: 2 * time.Minute}
}

// EnsureGroup creates the stream and consumer group if missing.
func (q *Queue) EnsureGroup(ctx context.Context) error {
	err := q.rdb.XGroupCreateMkStream(ctx, Stream, Group, "0").Err()
	if err != nil && err.Error() != "BUSYGROUP Consumer Group name already exists" {
		return fmt.Errorf("queue: create group: %w", err)
	}
	return nil
}

// Enqueue appends a job message.
func Enqueue(ctx context.Context, rdb *redis.Client, payload []byte) error {
	return rdb.XAdd(ctx, &redis.XAddArgs{Stream: Stream, MaxLen: maxLen, Approx: true,
		Values: map[string]any{"job": payload}}).Err()
}

// Next returns the next message: first any message idle longer than minIdle (its
// consumer likely died), else a new one, waiting up to block. Messages delivered more
// than MaxDeliveries times are moved to the dead-letter stream and skipped; the
// caller gets them back via the dead callback so it can fail the file closed.
func (q *Queue) Next(ctx context.Context, block time.Duration, dead func(Message)) (*Message, error) {
	msgs, _, err := q.rdb.XAutoClaim(ctx, &redis.XAutoClaimArgs{Stream: Stream, Group: Group,
		MinIdle: q.minIdle, Start: "0-0", Count: 1, Consumer: q.consumer}).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("queue: autoclaim: %w", err)
	}
	if len(msgs) == 0 {
		streams, err := q.rdb.XReadGroup(ctx, &redis.XReadGroupArgs{Group: Group, Consumer: q.consumer,
			Streams: []string{Stream, ">"}, Count: 1, Block: block}).Result()
		if errors.Is(err, redis.Nil) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("queue: read: %w", err)
		}
		if len(streams) == 0 || len(streams[0].Messages) == 0 {
			return nil, nil
		}
		msgs = streams[0].Messages
	}
	xm := msgs[0]
	m := &Message{ID: xm.ID}
	if s, ok := xm.Values["job"].(string); ok {
		m.Payload = []byte(s)
	}
	pend, err := q.rdb.XPendingExt(ctx, &redis.XPendingExtArgs{Stream: Stream, Group: Group,
		Start: xm.ID, End: xm.ID, Count: 1}).Result()
	if err == nil && len(pend) == 1 {
		m.Deliveries = pend[0].RetryCount
	}
	if m.Deliveries > MaxDeliveries {
		if err := q.rdb.XAdd(ctx, &redis.XAddArgs{Stream: DeadLetter, MaxLen: maxLen, Approx: true,
			Values: map[string]any{"job": string(m.Payload), "id": m.ID}}).Err(); err != nil {
			return nil, err
		}
		_ = q.Ack(ctx, m.ID)
		if dead != nil {
			dead(*m)
		}
		return nil, nil
	}
	return m, nil
}

// Ack removes a message from the pending list.
func (q *Queue) Ack(ctx context.Context, id string) error {
	return q.rdb.XAck(ctx, Stream, Group, id).Err()
}

// DoneChannel is the pub/sub channel announcing a file's terminal verdict. It is
// scoped by tenant so channel names never cross tenants.
func DoneChannel(tenantID, fileID string) string { return donePrefix + tenantID + ":" + fileID }

// PublishDone announces completion to synchronous waiters.
func PublishDone(ctx context.Context, rdb *redis.Client, tenantID, fileID string, payload []byte) error {
	return rdb.Publish(ctx, DoneChannel(tenantID, fileID), payload).Err()
}
