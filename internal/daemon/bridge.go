package daemon

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"time"
)

const (
	methodInitialize  = "initialize"
	methodInitialized = "notifications/initialized"

	listsChanged = `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/resources/list_changed"}` + "\n"

	errMsgDaemonStopped = "mcpgw: the shared daemon stopped before answering; this request may or may not have run. The next request reconnects."
	errMsgInputClosed   = "mcpgw: the client closed its input before the answer; this request may or may not have run."
)

// bridge relays JSON-RPC messages between one MCP client on stdio and the shared daemon,
// replacing the daemon connection when it drops so the client's session survives a restart.
type bridge struct {
	redial           func(context.Context) (*net.UnixConn, error)
	handshakeTimeout time.Duration
	logger           *slog.Logger
	fail             context.CancelCauseFunc

	stdoutMu sync.Mutex
	stdout   io.Writer

	// The fields below belong to the goroutine running forward.
	link *link
	// initialize and initialized are the client's own handshake messages, replayed on new
	// connections because the daemon keeps session state per connection.
	initialize  *message
	initialized *message
}

func bridgeStdio(parent context.Context, conn *net.UnixConn, stdin io.Reader, stdout io.Writer, b *bridge) error {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	b.stdout = stdout
	b.fail = cancel
	b.attach(ctx, conn, newMessageReader(conn), nil)

	done := make(chan error, 1)
	go func() { done <- b.forward(ctx, stdin) }()

	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		err = context.Cause(ctx)
	}
	if parent.Err() != nil {
		return parent.Err()
	}
	if isIgnorableBridgeErr(err) {
		return nil
	}
	return err
}

// forward relays client messages until stdin ends, then waits for the daemon's last answers.
func (b *bridge) forward(ctx context.Context, stdin io.Reader) error {
	messages := newMessageReader(stdin)
	for {
		msg, err := messages.next()
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if err != nil {
			b.link.closeInput()
			select {
			case <-b.link.done:
			case <-ctx.Done():
				return context.Cause(ctx)
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		switch msg.method() {
		case methodInitialize:
			b.initialize, b.initialized = msg, nil
		case methodInitialized:
			b.initialized = msg
		}
		if err := b.deliver(ctx, msg); err != nil {
			return err
		}
	}
}

// deliver sends msg to the daemon, reconnecting first if the connection dropped. Only requests
// reconnect: notifications and responses refer to a session that no longer exists.
func (b *bridge) deliver(ctx context.Context, msg *message) error {
	requests := msg.requests()
	for range 2 {
		if b.link.beginSend(requests) {
			n, err := b.link.conn.Write(msg.line)
			// A message cut before its last byte is not valid JSON, so the daemon cannot have run it.
			delivered := err == nil || n >= len(msg.line)-1
			if err != nil {
				_ = b.link.conn.Close()
			}
			unanswered := b.link.endSend(requests, delivered)
			if delivered {
				return b.writeErrors(unanswered, errMsgDaemonStopped)
			}
		}
		if len(requests) == 0 {
			return nil
		}
		if err := b.reconnect(ctx, msg.method() != methodInitialize); err != nil {
			return b.writeErrors(requests, "mcpgw: could not reconnect to the shared daemon: "+err.Error())
		}
	}
	return b.writeErrors(requests, "mcpgw: could not reconnect to the shared daemon: it closed the new connection")
}

func (b *bridge) reconnect(ctx context.Context, replay bool) error {
	// receive must finish answering the old connection's requests before IDs can be reused.
	<-b.link.done

	conn, err := b.redial(ctx)
	if err != nil {
		return err
	}
	reader := newMessageReader(conn)
	replay = replay && b.initialize != nil
	if replay {
		if err := b.replayHandshake(conn, reader); err != nil {
			_ = conn.Close()
			return fmt.Errorf("restore session: %w", err)
		}
	}
	b.logger.Info("reconnected to shared mcpgw daemon")
	var preamble []byte
	if replay {
		// The new daemon may run another version or manifest than the one the client listed.
		preamble = []byte(listsChanged)
	}
	b.attach(ctx, conn, reader, preamble)
	return nil
}

// replayHandshake repeats the client's initialize exchange and drops the duplicate answer.
func (b *bridge) replayHandshake(conn *net.UnixConn, reader *messageReader) error {
	if err := conn.SetDeadline(time.Now().Add(b.handshakeTimeout)); err != nil {
		return err
	}
	if _, err := conn.Write(b.initialize.line); err != nil {
		return err
	}
	msg, err := reader.next()
	if err != nil {
		return err
	}
	if len(msg.envelopes) != 1 || msg.envelopes[0].Error != nil {
		return fmt.Errorf("daemon rejected initialize: %s", bytes.TrimSpace(msg.line))
	}
	if b.initialized != nil {
		if _, err := conn.Write(b.initialized.line); err != nil {
			return err
		}
	}
	return conn.SetDeadline(time.Time{})
}

// attach makes conn the current connection. preamble is written to the client before its messages.
func (b *bridge) attach(ctx context.Context, conn *net.UnixConn, reader *messageReader, preamble []byte) {
	l := &link{conn: conn, done: make(chan struct{}), pending: make(map[string]pendingRequest)}
	b.link = l
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	go func() {
		defer close(l.done)
		defer stop()
		if err := b.receive(l, reader, preamble); err != nil {
			b.fail(err)
		}
	}()
}

// receive relays daemon messages until the connection ends, then answers what was left pending.
func (b *bridge) receive(l *link, reader *messageReader, preamble []byte) error {
	defer l.conn.Close()
	if err := b.write(preamble); err != nil {
		return err
	}
	for {
		msg, err := reader.next()
		if err != nil {
			break
		}
		l.answered(msg.responses())
		if err := b.write(msg.line); err != nil {
			return err
		}
	}
	// Unblocks a send still in progress before writing to a client that may not be reading.
	_ = l.conn.Close()
	unanswered, inputClosed := l.close()
	if inputClosed {
		return b.writeErrors(unanswered, errMsgInputClosed)
	}
	return b.writeErrors(unanswered, errMsgDaemonStopped)
}

func (b *bridge) writeErrors(ids []jsontext.Value, text string) error {
	type rpcError struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	for _, id := range ids {
		line, err := json.Marshal(struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      jsontext.Value `json:"id"`
			Error   rpcError       `json:"error"`
		}{"2.0", id, rpcError{Code: -32000, Message: text}}, jsontext.AllowInvalidUTF8(true))
		if err != nil {
			return err
		}
		if err := b.write(append(line, '\n')); err != nil {
			return err
		}
	}
	return nil
}

func (b *bridge) write(line []byte) error {
	if len(line) == 0 {
		return nil
	}
	b.stdoutMu.Lock()
	defer b.stdoutMu.Unlock()
	_, err := b.stdout.Write(line)
	return err
}

// link is one daemon connection and the client requests it still has to answer.
type link struct {
	conn *net.UnixConn
	done chan struct{} // closed once receive returns

	mu     sync.Mutex
	closed bool
	// inputClosed means that the client sends nothing more, which makes the daemon end the connection.
	inputClosed bool
	pending     map[string]pendingRequest
}

type pendingRequest struct {
	id jsontext.Value
	// sending marks a request whose write has not returned. Only the sender knows whether it was
	// delivered, so close leaves it for endSend to settle.
	sending bool
}

// beginSend records requests about to be written. It reports false if the connection has ended.
func (l *link) beginSend(ids []jsontext.Value) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	for _, id := range ids {
		l.pending[idKey(id)] = pendingRequest{id: id, sending: true}
	}
	return true
}

// endSend settles requests after their write returned. It returns those that were delivered but
// that the ended connection can no longer answer.
func (l *link) endSend(ids []jsontext.Value, delivered bool) []jsontext.Value {
	l.mu.Lock()
	defer l.mu.Unlock()
	var unanswered []jsontext.Value
	for _, id := range ids {
		key := idKey(id)
		switch _, waiting := l.pending[key]; {
		case !waiting:
		case !delivered:
			delete(l.pending, key)
		case l.closed:
			delete(l.pending, key)
			unanswered = append(unanswered, id)
		default:
			l.pending[key] = pendingRequest{id: id}
		}
	}
	return unanswered
}

func (l *link) answered(ids []jsontext.Value) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, id := range ids {
		delete(l.pending, idKey(id))
	}
}

func (l *link) closeInput() {
	l.mu.Lock()
	l.inputClosed = true
	l.mu.Unlock()
	_ = l.conn.CloseWrite()
}

// close ends the link. It returns the delivered requests that never got an answer, and whether
// the client had closed its input.
func (l *link) close() (unanswered []jsontext.Value, inputClosed bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for key, req := range l.pending {
		if !req.sending {
			delete(l.pending, key)
			unanswered = append(unanswered, req.id)
		}
	}
	return unanswered, l.inputClosed
}

// idKey normalizes an ID because the daemon may spell the same value differently when echoing it.
func idKey(id jsontext.Value) string {
	key := id.Clone()
	if err := key.Canonicalize(); err != nil {
		return string(id)
	}
	return string(key)
}

// message is one newline-terminated JSON-RPC message, or a batch of them.
type message struct {
	line      []byte
	envelopes []envelope
}

type envelope struct {
	ID     jsontext.Value `json:"id"`
	Method string         `json:"method"`
	Error  jsontext.Value `json:"error"`
}

func (m *message) method() string {
	if len(m.envelopes) != 1 {
		return ""
	}
	return m.envelopes[0].Method
}

// requests returns the IDs of the messages that expect an answer.
func (m *message) requests() []jsontext.Value { return m.ids(true) }

func (m *message) responses() []jsontext.Value { return m.ids(false) }

func (m *message) ids(hasMethod bool) []jsontext.Value {
	var ids []jsontext.Value
	for _, e := range m.envelopes {
		if e.ID != nil && (e.Method != "") == hasMethod {
			ids = append(ids, e.ID)
		}
	}
	return ids
}

type messageReader struct{ dec *jsontext.Decoder }

func newMessageReader(r io.Reader) *messageReader {
	return &messageReader{dec: jsontext.NewDecoder(r, jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))}
}

func (r *messageReader) next() (*message, error) {
	raw, err := r.dec.ReadValue()
	if err != nil {
		return nil, err
	}
	line := make([]byte, 0, len(raw)+1)
	line = append(append(line, raw...), '\n')
	m := &message{line: line}
	opts := json.JoinOptions(jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	// Messages with an unexpected shape are relayed as they are for the other side to reject.
	if raw.Kind() == '[' {
		_ = json.Unmarshal(raw, &m.envelopes, opts)
	} else {
		var e envelope
		_ = json.Unmarshal(raw, &e, opts)
		m.envelopes = []envelope{e}
	}
	return m, nil
}

func isIgnorableBridgeErr(err error) bool {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
		return true
	}
	return errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)
}
