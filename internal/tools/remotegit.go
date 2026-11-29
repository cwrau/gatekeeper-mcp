package tools

import (
	"context"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

type PushResult struct {
	NewTip   string
	Resigned []hostproto.ResignedCommit
	Stdout   string
}

type FetchResult struct {
	Path   string
	Size   int64
	SHA256 string
	Empty  bool
	Stdout string

	Branches []string
}

type DownloadTarget struct {
	Path     string
	MaxBytes int64
}

type downloadTargetKey struct{}

func WithDownloadTarget(ctx context.Context, t DownloadTarget) context.Context {
	return context.WithValue(ctx, downloadTargetKey{}, t)
}

func DownloadTargetFor(ctx context.Context) (DownloadTarget, bool) {
	t, ok := ctx.Value(downloadTargetKey{}).(DownloadTarget)
	return t, ok && t.Path != "" && t.MaxBytes > 0
}
