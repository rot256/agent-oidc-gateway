package sshgw_test

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// slowReadConn is Baxter's side of an agent's socket, reading slowly
// so the agent's upload piles up unread in the socket's buffers.
type slowReadConn struct {
	*net.TCPConn
}

func (c *slowReadConn) Read(p []byte) (int, error) {
	time.Sleep(2 * time.Millisecond)
	return c.TCPConn.Read(p)
}

// pausedReadConn is the agent's side of the connection; while paused,
// reads wait, as an agent busy elsewhere.
type pausedReadConn struct {
	net.Conn
	mu     sync.Mutex
	paused chan struct{}
	err    error
}

func (c *pausedReadConn) pause() {
	c.mu.Lock()
	c.paused = make(chan struct{})
	c.mu.Unlock()
}

func (c *pausedReadConn) resume() {
	c.mu.Lock()
	close(c.paused)
	c.paused = nil
	c.mu.Unlock()
}

func (c *pausedReadConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	paused := c.paused
	c.mu.Unlock()
	if paused != nil {
		<-paused
	}
	n, err := c.Conn.Read(p)
	if err != nil {
		c.mu.Lock()
		if c.err == nil {
			c.err = err
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *pausedReadConn) firstErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// TestShutdownWithUnreadUploadEndsWithEOF shuts the server down while the
// agent's upload sits unread in Baxter's socket and the agent itself
// is briefly not reading. Shutdown must give the agent a bounded moment to
// read the end of file and close its side before the socket is closed:
// closing at once with unread data sends a reset, which the agent then
// reads instead of the end of file still queued behind its unread data.
func TestShutdownWithUnreadUploadEndsWithEOF(t *testing.T) {
	env := newConcEnv(t)
	tcp := env.ln
	env.ln = wrappingListener{Listener: tcp, wrap: func(c net.Conn) net.Conn {
		return &slowReadConn{TCPConn: c.(*net.TCPConn)}
	}}
	env.serve()
	sess := env.newSession(t)
	raw, err := net.Dial("tcp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn := &pausedReadConn{Conn: raw}
	c, chans, reqs, err := ssh.NewClientConn(conn, tcp.Addr().String(), &ssh.ClientConfig{
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:            concBox + "+" + concAccount,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(sess.signer)},
		HostKeyCallback: ssh.FixedHostKey(env.srv.HostPublicKey()),
	})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	s, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := s.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := s.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, stdout) }()
	if err := s.Start("cat"); err != nil {
		t.Fatal(err)
	}
	uploading := make(chan struct{})
	go func() {
		chunk := make([]byte, 32<<10)
		var once sync.Once
		for {
			if _, err := stdin.Write(chunk); err != nil {
				return
			}
			once.Do(func() { close(uploading) })
		}
	}()
	<-uploading
	// Let the upload fill Baxter's socket buffers, and stop reading.
	time.Sleep(300 * time.Millisecond)
	conn.pause()
	time.Sleep(50 * time.Millisecond)
	closed := make(chan error, 1)
	go func() { closed <- env.srv.Close() }()
	time.Sleep(150 * time.Millisecond)
	conn.resume()
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the session did not end after the server shut down")
	}
	if err := conn.firstErr(); !errors.Is(err, io.EOF) {
		t.Fatalf("the agent's connection ended with %v, want end of file", err)
	}
}
