package heartbeat

import (
	"context"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const Interval = 15 * time.Second

func Middleware(every time.Duration) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			call, ok := req.(*mcp.CallToolRequest)
			if !ok || call.Params == nil || call.Session == nil || call.Params.GetProgressToken() == nil {
				return next(ctx, method, req)
			}
			beatCtx, cancel := context.WithCancel(ctx)
			var wg sync.WaitGroup
			wg.Go(func() { beat(beatCtx, every, call) })
			defer wg.Wait()
			defer cancel()
			return next(ctx, method, req)
		}
	}
}

func beat(ctx context.Context, every time.Duration, call *mcp.CallToolRequest) {
	t := time.NewTicker(every)
	defer t.Stop()
	for n := 1.0; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		p := &mcp.ProgressNotificationParams{ProgressToken: call.Params.GetProgressToken(), Progress: n, Message: "still working or waiting for the user"}
		if err := call.Session.NotifyProgress(ctx, p); err != nil {
			return
		}
	}
}
