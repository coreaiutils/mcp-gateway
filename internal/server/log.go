package server

import (
	"context"
	"log/slog"
)

// sdkLogHandler demotes the MCP SDK's INFO records to DEBUG. The SDK writes several of them for
// every session, which buries the warnings in the daemon's log.
type sdkLogHandler struct{ slog.Handler }

func (h sdkLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.Handler.Enabled(ctx, demoteInfo(level))
}

func (h sdkLogHandler) Handle(ctx context.Context, r slog.Record) error {
	r.Level = demoteInfo(r.Level)
	return h.Handler.Handle(ctx, r)
}

func (h sdkLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return sdkLogHandler{h.Handler.WithAttrs(attrs)}
}

func (h sdkLogHandler) WithGroup(name string) slog.Handler {
	return sdkLogHandler{h.Handler.WithGroup(name)}
}

func demoteInfo(level slog.Level) slog.Level {
	if level == slog.LevelInfo {
		return slog.LevelDebug
	}
	return level
}
