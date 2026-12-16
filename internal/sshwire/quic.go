package sshwire

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/ssh"
)

// A baxter-ssh/1 connection carries one operation. The client opens control
// (stream 0) and stdin/stdout (4). The server opens stderr (3). Neither side
// waits for application input before making its streams visible.
type Open struct {
	Version     string
	Operation   string // git, exec, shell or sftp
	Box         string
	Account     string
	Command     string
	GitProtocol string
	PTY         []byte
}

// Message carries a bounded SSH channel request on the control stream.
// Data bytes never share its flow-control window.
type Message struct {
	Type    string
	Payload []byte
}

const (
	maxOpen      = 128 << 10
	maxMessage   = 32 << 10
	setupTimeout = 15 * time.Second
)

var ErrProtocol = errors.New("invalid Baxter SSH session")
var ErrMissingExit = errors.New("SSH channel closed without an exit status or signal")

func writeFrame(w io.Writer, v any, limit int) error {
	data := ssh.Marshal(v)
	if len(data) > limit {
		return ErrProtocol
	}
	_, err := w.Write(binary.BigEndian.AppendUint32(nil, uint32(len(data))))
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func readFrame(r io.Reader, v any, limit int) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > uint32(limit) {
		return ErrProtocol
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	if err := ssh.Unmarshal(data, v); err != nil {
		return ErrProtocol
	}
	return nil
}

func checkStream(r io.Reader, want byte) error {
	var id [1]byte
	if _, err := io.ReadFull(r, id[:]); err != nil {
		return err
	}
	if id[0] != want {
		return ErrProtocol
	}
	return nil
}

// Client owns the client side after the QUIC handshake.
type Client struct {
	conn    *quic.Conn
	control *quic.Stream
	Data    *quic.Stream
	Stderr  *quic.ReceiveStream
	stop    func() bool
}

// Start takes ownership of conn, including on failure. Cancelling ctx
// interrupts blocked reads and writes for the lifetime of the invocation.
func Start(ctx context.Context, conn *quic.Conn, req Open) (*Client, error) {
	c := &Client{conn: conn}
	c.stop = context.AfterFunc(ctx, func() { _ = conn.CloseWithError(1, "cancelled") })
	ready := false
	defer func() {
		if !ready {
			_ = c.Close()
		}
	}()
	setup, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	var err error
	if c.control, err = conn.OpenStream(); err != nil {
		return nil, err
	}
	if c.Data, err = conn.OpenStream(); err != nil {
		return nil, err
	}
	deadline, _ := setup.Deadline()
	_ = c.control.SetWriteDeadline(deadline)
	_ = c.Data.SetWriteDeadline(deadline)
	if err = writeFrame(c.control, &req, maxOpen); err != nil {
		return nil, err
	}
	if _, err = c.Data.Write([]byte{4}); err != nil {
		return nil, err
	}
	if c.Stderr, err = conn.AcceptUniStream(setup); err != nil {
		return nil, err
	}
	_ = c.Stderr.SetReadDeadline(deadline)
	if err = checkStream(c.Stderr, 3); err != nil {
		return nil, err
	}
	_ = c.control.SetWriteDeadline(time.Time{})
	_ = c.Data.SetWriteDeadline(time.Time{})
	_ = c.Stderr.SetReadDeadline(time.Time{})
	ready = true
	return c, nil
}

func (c *Client) Close() error {
	c.stop()
	return c.conn.CloseWithError(0, "")
}

// Send is called from a single control pump.
func (c *Client) Send(msg Message) error { return writeFrame(c.control, &msg, maxMessage) }

// Receive drains both output streams and the final control result. A FIN
// on just one stream, a reset or conflicting results cannot signal success.
// Input is copied separately so a command can end while stdin remains open.
func (c *Client) Receive(stdout, stderr io.Writer, started func() error) (Message, error) {
	done := make(chan error, 2)
	pump := func(dst io.Writer, src io.Reader) {
		if dst == nil {
			dst = io.Discard
		}
		_, err := io.Copy(dst, src)
		if err != nil {
			_ = c.conn.CloseWithError(1, "output failed")
		}
		done <- err
	}
	go pump(stdout, c.Data)
	go pump(stderr, c.Stderr)
	var result Message
	err := readFrame(c.control, &result, maxMessage)
	if err == nil && result.Type == "started" && len(result.Payload) == 0 && started != nil {
		if err = started(); err == nil {
			err = readFrame(c.control, &result, maxMessage)
		}
	}
	if err == nil {
		switch ChannelRequestType(result.Type) {
		case ReqExitStatus:
			if len(result.Payload) != 4 {
				err = ErrProtocol
			}
		case ReqExitSignal:
			var sig struct {
				Signal            string
				CoreDumped        bool
				Message, Language string
			}
			if ssh.Unmarshal(result.Payload, &sig) != nil || sig.Signal == "" {
				err = ErrProtocol
			}
		default:
			err = ErrProtocol
		}
	}
	if err == nil {
		var extra [1]byte
		if n, end := c.control.Read(extra[:]); n != 0 || end != io.EOF {
			err = ErrProtocol
		}
	}
	if errors.Is(err, io.EOF) {
		// The control FIN can overtake already sent stdout and stderr. Drain
		// both for a bounded time and still report the missing exit status.
		deadline := time.Now().Add(5 * time.Second)
		_ = c.Data.SetReadDeadline(deadline)
		_ = c.Stderr.SetReadDeadline(deadline)
		err = ErrMissingExit
	} else if err != nil {
		_ = c.conn.CloseWithError(1, "incomplete result")
	}
	for range 2 {
		if e := <-done; err == nil {
			err = e
		}
	}
	if err != nil {
		return Message{}, fmt.Errorf("SSH session with Baxter ended before completion: %w", err)
	}
	return result, nil
}

// ServerChannel adapts the independent data and diagnostic streams to
// the channel interface used by the Git and SSH relays.
type ServerChannel struct {
	conn          *quic.Conn
	control, data *quic.Stream
	stderr        *quic.SendStream
	finish        sync.Once
	closeData     sync.Once
}

var _ ssh.Channel = (*ServerChannel)(nil)

func Accept(ctx context.Context, conn *quic.Conn) (*ServerChannel, Open, error) {
	setup, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	deadline, _ := setup.Deadline()
	var req Open
	control, err := conn.AcceptStream(setup)
	if err != nil {
		return nil, req, err
	}
	_ = control.SetReadDeadline(deadline)
	if err = readFrame(control, &req, maxOpen); err != nil {
		return nil, req, err
	}
	data, err := conn.AcceptStream(setup)
	if err != nil {
		return nil, req, err
	}
	_ = data.SetReadDeadline(deadline)
	if err = checkStream(data, 4); err != nil {
		return nil, req, err
	}
	stderr, err := conn.OpenUniStream()
	if err != nil {
		return nil, req, err
	}
	_ = stderr.SetWriteDeadline(deadline)
	if _, err = stderr.Write([]byte{3}); err != nil {
		return nil, req, err
	}
	_ = control.SetReadDeadline(time.Time{})
	_ = data.SetReadDeadline(time.Time{})
	_ = stderr.SetWriteDeadline(time.Time{})
	return &ServerChannel{conn: conn, control: control, data: data, stderr: stderr}, req, nil
}

func (s *ServerChannel) Read(p []byte) (int, error)  { return s.data.Read(p) }
func (s *ServerChannel) Write(p []byte) (int, error) { return s.data.Write(p) }
func (s *ServerChannel) Stderr() io.ReadWriter       { return diagnostics{s.stderr} }

type diagnostics struct{ io.Writer }

func (diagnostics) Read([]byte) (int, error) { return 0, io.EOF }

func (s *ServerChannel) Next() (Message, error) {
	var msg Message
	err := readFrame(s.control, &msg, maxMessage)
	return msg, err
}

func (s *ServerChannel) SendRequest(name string, reply bool, payload []byte) (bool, error) {
	if reply {
		return false, ErrProtocol
	}
	err := writeFrame(s.control, &Message{Type: name, Payload: payload}, maxMessage)
	return err == nil, err
}

func (s *ServerChannel) CloseWrite() error {
	var err error
	s.closeData.Do(func() { err = errors.Join(s.data.Close(), s.stderr.Close()) })
	return err
}

func (s *ServerChannel) Close() error {
	var err error
	s.finish.Do(func() { err = errors.Join(s.CloseWrite(), s.control.Close()) })
	return err
}

// Drain keeps the transport alive for the client to observe all FINs.
// Closing a QUIC connection directly after sending would lose queued bytes.
func (s *ServerChannel) Drain(ctx context.Context) {
	_ = s.Close()
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	select {
	case <-s.conn.Context().Done():
	case <-ctx.Done():
	case <-timer.C:
	}
}
