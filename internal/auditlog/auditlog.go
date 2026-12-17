package auditlog

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// HTTPMethod maps caller-supplied methods to the fixed HTTP audit vocabulary.
func HTTPMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodTrace, http.MethodConnect:
		return method
	default:
		return "other"
	}
}

// Entry is a single audit log record kept in the rolling in-memory tail
// for the owner status page (§10b, §11).
type Entry struct {
	Time      time.Time
	Level     string
	Message   string
	Attrs     []Attr
	ClientKey string
}

// ClientRingKey returns an opaque ring identifier derived from a validated
// configured client name (matching agentpki.ValidClientName), or "" if client
// is empty or invalid.
func ClientRingKey(client string) string {
	if !validClientName(client) {
		return ""
	}
	sum := sha256.Sum256([]byte(client))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func validClientName(name string) bool {
	if name == "" || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// Sink receives audit entries as they are recorded.
type Sink interface {
	Record(Entry)
}

// Attr is a key/value pair attached to an audit Entry.
type Attr struct {
	Key   string
	Value string
}

// Logger emits structured JSON logs via log/slog and retains a bounded rolling
// tail in memory. Callers must not pass credentials to the logger.
type Logger struct {
	slog   *slog.Logger
	stderr *slog.Logger // writes to the output stream only, bypassing the in-memory ring and window
	tail   *ringBuffer
	window *lineWindow
}

// New creates an audit Logger writing JSON to w (defaults to os.Stderr if nil),
// retaining the last tailSize entries in memory (defaults to 200 if <= 0) and
// the JSON lines of the last WindowSpan for Window.
func New(w io.Writer, tailSize int, opts ...Option) *Logger {
	if w == nil {
		w = os.Stderr
	}
	if tailSize <= 0 {
		tailSize = 200
	}
	o := options{now: time.Now, windowMaxBytes: DefaultWindowMaxBytes, level: slog.LevelInfo}
	for _, opt := range opts {
		opt(&o)
	}
	out := &outputWriter{w: w, window: newLineWindow(o.now, o.windowMaxBytes)}
	handlerOpts := &slog.HandlerOptions{Level: o.level}
	rb := newRingBuffer(tailSize)
	h := &teeHandler{
		next:   slog.NewJSONHandler(recordWriter{out: out, keep: true}, handlerOpts),
		unkept: slog.NewJSONHandler(recordWriter{out: out}, handlerOpts),
		tail:   rb,
	}
	return &Logger{
		slog:   slog.New(h),
		stderr: slog.New(slog.NewJSONHandler(recordWriter{out: out}, handlerOpts)),
		tail:   rb,
		window: out.window,
	}
}

// Slog returns the underlying *slog.Logger for structured logging.
func (l *Logger) Slog() *slog.Logger {
	return l.slog
}

// Info logs a structured informational audit event.
func (l *Logger) Info(msg string, args ...any) {
	l.slog.Info(msg, args...)
}

// Warn logs a structured warning audit event.
func (l *Logger) Warn(msg string, args ...any) {
	l.slog.Warn(msg, args...)
}

// Error logs a structured error audit event.
func (l *Logger) Error(msg string, args ...any) {
	l.slog.Error(msg, args...)
}

// TLSHandshakeErrorKind classifies TLS handshake failures solely by typed
// errors from crypto/tls, crypto/x509, net, io, and context.
type TLSHandshakeErrorKind string

const (
	TLSHandshakeErrorRecordHeader TLSHandshakeErrorKind = "record_header"
	TLSHandshakeErrorAlert        TLSHandshakeErrorKind = "alert"
	TLSHandshakeErrorCertificate  TLSHandshakeErrorKind = "certificate"
	TLSHandshakeErrorTimeout      TLSHandshakeErrorKind = "timeout"
	TLSHandshakeErrorEOF          TLSHandshakeErrorKind = "eof"
	TLSHandshakeErrorCanceled     TLSHandshakeErrorKind = "canceled"
	TLSHandshakeErrorNet          TLSHandshakeErrorKind = "net"
	TLSHandshakeErrorOther        TLSHandshakeErrorKind = "other"
)

// ClassifyTLSHandshakeError classifies a tls.Conn.HandshakeContext error using
// typed errors only (never string matching).
func ClassifyTLSHandshakeError(err error) TLSHandshakeErrorKind {
	var recErr tls.RecordHeaderError
	if errors.As(err, &recErr) {
		return TLSHandshakeErrorRecordHeader
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return TLSHandshakeErrorAlert
	}
	var (
		certVerify  *tls.CertificateVerificationError
		unknownAuth x509.UnknownAuthorityError
		certInvalid x509.CertificateInvalidError
		hostErr     x509.HostnameError
		sysRootsErr x509.SystemRootsError
		unhandled   x509.UnhandledCriticalExtension
		insecAlg    x509.InsecureAlgorithmError
	)
	if errors.As(err, &certVerify) ||
		errors.As(err, &unknownAuth) ||
		errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &sysRootsErr) ||
		errors.As(err, &unhandled) ||
		errors.As(err, &insecAlg) {
		return TLSHandshakeErrorCertificate
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return TLSHandshakeErrorTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return TLSHandshakeErrorTimeout
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return TLSHandshakeErrorEOF
	}
	if errors.Is(err, context.Canceled) {
		return TLSHandshakeErrorCanceled
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return TLSHandshakeErrorNet
	}
	return TLSHandshakeErrorOther
}

// LogTLSHandshakeError logs a typed TLS handshake failure to the output stream
// only (bypassing the in-memory audit ring) so scanners cannot evict useful
// entries. It is nil-safe.
func (l *Logger) LogTLSHandshakeError(server string, err error) {
	if l == nil || l.stderr == nil || err == nil {
		return
	}
	l.stderr.Warn("tls_handshake_error", "server", server, "kind", string(ClassifyTLSHandshakeError(err)))
}

type httpServerErrorWriter struct {
	log    *Logger
	server string
}

func (w *httpServerErrorWriter) Write(p []byte) (int, error) {
	if w.log != nil {
		w.log.Warn("http_server_error", "server", w.server, Unauthenticated())
	}
	return len(p), nil
}

// HTTPServerErrorLogger returns a standard library *log.Logger for
// net/http.Server.ErrorLog. It emits a single structured http_server_error
// event without parsing or logging raw message text. TLS handshakes are
// performed before net/http sees connections so handshake noise never reaches
// ErrorLog or the in-memory audit ring.
// It is nil-safe: calling it on a nil Logger returns a discarding logger.
func (l *Logger) HTTPServerErrorLogger(server string) *stdlog.Logger {
	return stdlog.New(&httpServerErrorWriter{
		log:    l,
		server: server,
	}, "", 0)
}

// Enabled reports whether the Logger writes entries at level.
func (l *Logger) Enabled(level slog.Level) bool {
	return l.slog.Handler().Enabled(context.Background(), level)
}

// Emit logs a structured audit event at level and returns any sink write
// error. An event below the Logger's level is dropped.
func (l *Logger) Emit(level slog.Level, msg string, args ...any) error {
	if !l.Enabled(level) {
		return nil
	}
	var pcs [1]uintptr
	runtime.Callers(2, pcs[:])
	r := slog.NewRecord(time.Now(), level, msg, pcs[0])
	r.Add(args...)
	return l.slog.Handler().Handle(context.Background(), r)
}

// NewQueued returns a Logger that shares l's rolling tail and routes every log
// record to enqueue without performing synchronous sink I/O.
func (l *Logger) NewQueued(enqueue func(level slog.Level, msg string, args ...any)) *Logger {
	return &Logger{
		slog:   slog.New(&queuedHandler{enqueue: enqueue}),
		stderr: l.stderr,
		tail:   l.tail,
		window: l.window,
	}
}

type queuedHandler struct {
	enqueue func(level slog.Level, msg string, args ...any)
	attrs   []slog.Attr
	group   string
}

func (h *queuedHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *queuedHandler) Handle(_ context.Context, r slog.Record) error {
	args := make([]any, 0, (len(h.attrs)+r.NumAttrs())*2)
	prefix := ""
	if h.group != "" {
		prefix = h.group + "."
	}
	for _, a := range h.attrs {
		args = append(args, prefix+a.Key, a.Value.Any())
	}
	r.Attrs(func(a slog.Attr) bool {
		args = append(args, prefix+a.Key, a.Value.Any())
		return true
	})
	h.enqueue(r.Level, r.Message, args...)
	return nil
}

func (h *queuedHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := *h
	out.attrs = append(slices.Clone(h.attrs), attrs...)
	return &out
}

func (h *queuedHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	out := *h
	if out.group == "" {
		out.group = name
	} else {
		out.group += "." + name
	}
	return &out
}

// Tail returns a copy of the most recent audit log entries, oldest first.
func (l *Logger) Tail() []Entry {
	return l.tail.snapshot()
}

// Capacity returns the rolling tail size configured on l.
func (l *Logger) Capacity() int {
	return l.tail.capacity()
}

// AttachSink atomically registers or retrieves a keyed Sink on l. On first
// registration for key, init is called with the current rolling tail snapshot
// and tail capacity before any subsequent entries are delivered to Record.
func (l *Logger) AttachSink(key any, init func(initial []Entry, capacity int) Sink) Sink {
	return l.tail.attachSink(key, init)
}

type teeHandler struct {
	next slog.Handler
	// unkept writes the same JSON as next but leaves the line out of the
	// window; records marked Unauthenticated go there.
	unkept slog.Handler
	// unauthenticated is set when WithAttrs received the Unauthenticated
	// marker.
	unauthenticated bool
	tail            *ringBuffer
	attrs           []Attr
	clientKey       string
	group           string
}

func extractClientKey(group string, a slog.Attr) (string, bool) {
	if group != "" || a.Key != "client" {
		return "", false
	}
	v := a.Value.Resolve()
	if v.Kind() != slog.KindString {
		return "", true
	}
	return ClientRingKey(v.String()), true
}

func (h *teeHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *teeHandler) tailAttr(a slog.Attr) Attr {
	key := a.Key
	if h.group != "" {
		key = h.group + "." + key
	}
	v := a.Value.Resolve()
	if values, ok := v.Any().([]string); ok {
		return Attr{Key: key, Value: "[" + strings.Join(values, " ") + "]"}
	}
	return Attr{Key: key, Value: v.String()}
}

func (h *teeHandler) Handle(ctx context.Context, r slog.Record) error {
	collected := slices.Clone(h.attrs)
	clientKey := h.clientKey
	unauthenticated := h.unauthenticated
	r.Attrs(func(a slog.Attr) bool {
		if isUnauthenticatedMarker(a) {
			unauthenticated = true
			return true
		}
		if ck, ok := extractClientKey(h.group, a); ok {
			clientKey = ck
		}
		a.Value = a.Value.Resolve()
		if !a.Equal(slog.Attr{}) {
			collected = append(collected, h.tailAttr(a))
		}
		return true
	})

	ts := r.Time
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	h.tail.push(Entry{
		Time:      ts.UTC(),
		Level:     r.Level.String(),
		Message:   r.Message,
		Attrs:     collected,
		ClientKey: clientKey,
	})
	if unauthenticated {
		return h.unkept.Handle(ctx, withoutUnauthenticatedMarker(r))
	}
	return h.next.Handle(ctx, r)
}

func (h *teeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := *h
	out.attrs = slices.Clone(h.attrs)
	attrs = slices.DeleteFunc(slices.Clone(attrs), func(a slog.Attr) bool {
		if isUnauthenticatedMarker(a) {
			out.unauthenticated = true
			return true
		}
		return false
	})
	for _, a := range attrs {
		if ck, ok := extractClientKey(h.group, a); ok {
			out.clientKey = ck
		}
		a.Value = a.Value.Resolve()
		if !a.Equal(slog.Attr{}) {
			out.attrs = append(out.attrs, h.tailAttr(a))
		}
	}
	out.next = h.next.WithAttrs(attrs)
	out.unkept = h.unkept.WithAttrs(attrs)
	return &out
}

func (h *teeHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	out := *h
	out.next = h.next.WithGroup(name)
	out.unkept = h.unkept.WithGroup(name)
	out.group = name
	if h.group != "" {
		out.group = h.group + "." + name
	}
	return &out
}

type ringBuffer struct {
	mu      sync.Mutex
	entries []Entry
	next    int
	full    bool
	sinks   map[any]Sink
}

func newRingBuffer(size int) *ringBuffer {
	return &ringBuffer{entries: make([]Entry, size)}
}

func (r *ringBuffer) capacity() int {
	return len(r.entries)
}

func (r *ringBuffer) push(e Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries[r.next] = e
	r.next = (r.next + 1) % len(r.entries)
	if r.next == 0 {
		r.full = true
	}
	for _, sink := range r.sinks {
		sink.Record(e)
	}
}

func (r *ringBuffer) attachSink(key any, init func(initial []Entry, capacity int) Sink) Sink {
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.sinks[key]; ok {
		return existing
	}
	sink := init(r.snapshotLocked(), len(r.entries))
	if sink != nil {
		if r.sinks == nil {
			r.sinks = make(map[any]Sink)
		}
		r.sinks[key] = sink
	}
	return sink
}

func (r *ringBuffer) snapshot() []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.snapshotLocked()
}

func (r *ringBuffer) snapshotLocked() []Entry {
	if !r.full {
		out := make([]Entry, r.next)
		copy(out, r.entries[:r.next])
		return out
	}
	out := make([]Entry, len(r.entries))
	n := copy(out, r.entries[r.next:])
	copy(out[n:], r.entries[:r.next])
	return out
}
