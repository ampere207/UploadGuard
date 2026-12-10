// Package storage wraps S3/MinIO access for the quarantine, clean and forensics
// buckets (spec §8.2). Object keys are always t/<tenant_id>/<file_id>/<variant>,
// built from validated identifiers, never from user input.
//
// Handles untrusted input: no (it moves opaque bytes; it never parses them).
package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// Bucket names (spec §8.2).
const (
	BucketQuarantine = "ug-quarantine"
	BucketClean      = "ug-clean"
	BucketForensics  = "ug-forensics"
)

// Config holds one principal's credentials. Each component uses its own principal:
// only the orchestrator's may write ug-clean.
type Config struct {
	Endpoint  string
	AccessKey string
	SecretKey string
	UseTLS    bool
}

// Client is a thin S3 client.
type Client struct{ mc *minio.Client }

// New creates a client. It does not contact the server.
func New(c Config) (*Client, error) {
	if c.Endpoint == "" || c.AccessKey == "" || c.SecretKey == "" {
		return nil, errors.New("storage: endpoint and credentials are required")
	}
	mc, err := minio.New(c.Endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(c.AccessKey, c.SecretKey, ""),
		Secure: c.UseTLS,
	})
	if err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}
	return &Client{mc: mc}, nil
}

var (
	tenantRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	variantRe = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
)

// Key builds an object key from validated components.
func Key(tenantID, fileID, variant string) (string, error) {
	if !tenantRe.MatchString(tenantID) {
		return "", errors.New("storage: invalid tenant id")
	}
	if _, err := uuid.Parse(fileID); err != nil {
		return "", errors.New("storage: invalid file id")
	}
	if !variantRe.MatchString(variant) {
		return "", errors.New("storage: invalid variant")
	}
	return "t/" + tenantID + "/" + fileID + "/" + variant, nil
}

// Get opens an object for streaming. Errors may surface on Read.
func (c *Client) Get(ctx context.Context, bucket, key string) (io.ReadCloser, error) {
	obj, err := c.mc.GetObject(ctx, bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, fmt.Errorf("storage get: %w", err)
	}
	return obj, nil
}

// Put uploads size bytes from r with a canonical content type and metadata.
func (c *Client) Put(ctx context.Context, bucket, key string, r io.Reader, size int64, contentType string, meta map[string]string) error {
	_, err := c.mc.PutObject(ctx, bucket, key, r, size, minio.PutObjectOptions{ContentType: contentType, UserMetadata: meta})
	if err != nil {
		return fmt.Errorf("storage put: %w", err)
	}
	return nil
}

// Delete removes an object.
func (c *Client) Delete(ctx context.Context, bucket, key string) error {
	if err := c.mc.RemoveObject(ctx, bucket, key, minio.RemoveObjectOptions{}); err != nil {
		return fmt.Errorf("storage delete: %w", err)
	}
	return nil
}

// Copy performs a server-side copy (used for quarantine → forensics).
func (c *Client) Copy(ctx context.Context, srcBucket, srcKey, dstBucket, dstKey string) error {
	_, err := c.mc.CopyObject(ctx,
		minio.CopyDestOptions{Bucket: dstBucket, Object: dstKey},
		minio.CopySrcOptions{Bucket: srcBucket, Object: srcKey})
	if err != nil {
		return fmt.Errorf("storage copy: %w", err)
	}
	return nil
}

// PresignPost returns a browser-direct presigned POST for exactly key in bucket,
// with the size enforced by storage via content-length-range [1, maxBytes]
// (spec §7.3, ADR-11).
func (c *Client) PresignPost(ctx context.Context, bucket, key string, maxBytes int64, expires time.Time) (string, map[string]string, error) {
	p := minio.NewPostPolicy()
	if err := p.SetBucket(bucket); err != nil {
		return "", nil, err
	}
	if err := p.SetKey(key); err != nil {
		return "", nil, err
	}
	if err := p.SetContentLengthRange(1, maxBytes); err != nil {
		return "", nil, err
	}
	if err := p.SetExpires(expires); err != nil {
		return "", nil, err
	}
	u, fields, err := c.mc.PresignedPostPolicy(ctx, p)
	if err != nil {
		return "", nil, fmt.Errorf("storage presign: %w", err)
	}
	return u.String(), fields, nil
}
