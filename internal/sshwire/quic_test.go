package sshwire

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func session(t *testing.T, run func(*ServerChannel, Open)) *Client {
	t.Helper()
	listener := httptest.NewTLSServer(nil)
	cert := listener.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(listener.Certificate())
	listener.Close()
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"test"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	t.Cleanup(cancel)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.CloseWithError(0, "")
		ch, req, err := Accept(ctx, c)
		if err != nil {
			t.Error(err)
			return
		}
		if req.Command != "test" || req.Operation != "exec" {
			t.Error("wrong request")
		}
		run(ch, req)
		ch.Drain(ctx)
	}()
	conn, err := quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{RootCAs: roots, NextProtos: []string{"test"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := Start(ctx, conn, Open{Operation: "exec", Command: "test", Box: "server", Account: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(); <-done })
	return client
}

func TestIndependentSSHStreams(t *testing.T) {
	content := bytes.Repeat([]byte{0, 255, 1}, 1<<20)
	c := session(t, func(s *ServerChannel, _ Open) {
		if _, err := s.SendRequest("started", false, nil); err != nil {
			t.Error(err)
		}
		if _, err := s.Write(content); err != nil {
			t.Error(err)
			return
		}
		in, err := io.ReadAll(s)
		if err != nil || string(in) != "input" {
			t.Errorf("stdin: %q, %v", in, err)
		}
		if _, err := SendExitStatus(s, 42); err != nil {
			t.Error(err)
		}
		if _, err := s.Stderr().Write(content); err != nil {
			t.Error(err)
		}
	})
	var out, diagnostics bytes.Buffer
	msg, err := c.Receive(&out, &diagnostics, func() error {
		if _, err := io.WriteString(c.Data, "input"); err != nil {
			return err
		}
		return c.Data.Close()
	})
	if err != nil || !bytes.Equal(msg.Payload, ExitStatusPayload(42)) || !bytes.Equal(out.Bytes(), content) || !bytes.Equal(diagnostics.Bytes(), content) {
		t.Fatalf("result=%+v stdout=%d stderr=%d err=%v", msg, out.Len(), diagnostics.Len(), err)
	}
}

func TestControlWhileOutputBlocked(t *testing.T) {
	start := make(chan struct{})
	ack := make(chan struct{})
	c := session(t, func(s *ServerChannel, _ Open) {
		done := make(chan error, 1)
		go func() { _, err := s.Write(make([]byte, 4<<20)); done <- err }()
		close(start)
		m, err := s.Next()
		if err != nil || m.Type != "window-change" {
			t.Errorf("control: %+v %v", m, err)
		}
		close(ack)
		if err := <-done; err != nil {
			t.Error(err)
		}
		_, _ = SendExitStatus(s, 0)
	})
	<-start
	if err := c.Send(Message{Type: "window-change", Payload: make([]byte, 16)}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ack:
	case <-time.After(3 * time.Second):
		t.Fatal("control blocked by stdout")
	}
	// No stdin and no FIN. The remote command still has to complete.
	if _, err := c.Receive(nil, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestSSHRequiresCompleteResult(t *testing.T) {
	for _, n := range []int{0, 2} {
		c := session(t, func(s *ServerChannel, _ Open) {
			for range n {
				_, _ = SendExitStatus(s, 0)
			}
		})
		if _, err := c.Receive(nil, nil, nil); err == nil {
			t.Fatalf("accepted %d statuses", n)
		}
		_ = c.Close()
	}
	var msg Message
	if err := readFrame(bytes.NewReader([]byte{255, 255, 255, 255}), &msg, maxMessage); !errors.Is(err, ErrProtocol) {
		t.Fatal(err)
	}
}
