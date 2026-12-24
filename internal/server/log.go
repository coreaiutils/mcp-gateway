package server

import (
	"context"
	"log/slog"
)

// sdkLogHandler demotes the MCP SDK's routine records to DEBUG. The SDK writes several of them for
// every session, which buries the real problems in the daemon's log.
type sdkLogHandler struct{ slog.Handler }

func (h sdkLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.Handler.Enabled(ctx, demoteInfo(level))
}

func (h sdkLogHandler) Handle(ctx context.Context, r slog.Record) error {
	r.Level = demoteInfo(r.Level)
	if isRoutineClose(r) {
		r.Level = slog.LevelDebug
		if !h.Handler.Enabled(ctx, r.Level) {
			return nil // The caller asked Enabled about the original level.
		}
	}
	return h.Handler.Handle(ctx, r)
}

// isRoutineClose reports whether r only says that a session ended. The SDK logs these as problems:
//   - Every session still open when the daemon stops.
//   - Every client that leaves with a subscriptions/listen request open. That request has no
//     answer until the session ends, when nobody is left to read it.
func isRoutineClose(r slog.Record) bool {
	switch r.Message {
	case "server run cancelled":
		return true
	case "failed to write response":
		listen := false
		r.Attrs(func(a slog.Attr) bool {
			listen = a.Key == "method" && a.Value.String() == "subscriptions/listen"
			return !listen
		})
		return listen
	}
	return false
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
