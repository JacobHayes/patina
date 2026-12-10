package patina

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBuildRegisterBodyOmitsDeadlineForNonDeadline(t *testing.T) {
	for _, kind := range []string{"always", "sometimes", "unreachable"} {
		body := buildRegisterBody("inv.one", kind, 0)
		if _, has := body["deadline_ns"]; has {
			t.Fatalf("kind %q should not include deadline_ns: %#v", kind, body)
		}
	}
	dl := buildRegisterBody("op.done", "deadline", 25_000_000)
	if got, ok := dl["deadline_ns"]; !ok || got != int64(25_000_000) {
		t.Fatalf("deadline missing deadline_ns: %#v", dl)
	}
}

func TestTryNewDeadlineBounds(t *testing.T) {
	if _, err := TryNewDeadline("z", 0); !errors.Is(err, ErrInvalidDeadline) {
		t.Fatalf("expected ErrInvalidDeadline for 0, got %v", err)
	}
	if _, err := TryNewDeadline("neg", -time.Millisecond); !errors.Is(err, ErrInvalidDeadline) {
		t.Fatalf("expected ErrInvalidDeadline for negative, got %v", err)
	}
	dl, err := TryNewDeadline("ok", 50*time.Millisecond)
	if err != nil || dl.deadlineNs != 50_000_000 {
		t.Fatalf("unexpected result: dl=%+v err=%v", dl, err)
	}
}

func TestHypSocketPerRequestConnectReadCloseAndCacheAfterAck(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "rig.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	var conns atomic.Int32
	received := make(chan string, 4)

	go func() {
		for idx := 0; idx < 3; idx++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			line, _ := bufio.NewReader(c).ReadString('\n')
			received <- line
			if idx == 0 {
				_, _ = c.Write([]byte("{\"error\":\"busy\"}\n"))
			} else {
				_, _ = c.Write([]byte("{\"accepted\":true}\n"))
			}
			_ = c.Close()
		}
	}()

	cache := newRegCache()
	send := func(v any) error { return hypSendTo(sock, v) }

	// 1st attempt rejected -> must NOT be cached.
	if err := registerInlineWith(cache, send, stHyp, "inv.a", "always", kindAlways, 0); !errors.Is(err, ErrRigRejected) {
		t.Fatalf("expected ErrRigRejected on first attempt, got %v", err)
	}

	// 2nd attempt accepted -> cached.
	if err := registerInlineWith(cache, send, stHyp, "inv.a", "always", kindAlways, 0); err != nil {
		t.Fatalf("expected second attempt to succeed, got %v", err)
	}

	// Identical 3rd call hits cache without dialing socket.
	if err := registerInlineWith(cache, send, stHyp, "inv.a", "always", kindAlways, 0); err != nil {
		t.Fatalf("expected cached hit, got %v", err)
	}

	// Conflicting re-registration rejected without dialing socket.
	if err := registerInlineWith(cache, send, stHyp, "inv.a", "deadline", kindDeadline, 1000); !errors.Is(err, ErrRegistrationConflict) {
		t.Fatalf("expected ErrRegistrationConflict, got %v", err)
	}

	// New deadline registration hits socket (3rd connection) and includes deadline_ns.
	if err := registerInlineWith(cache, send, stHyp, "dl.b", "deadline", kindDeadline, 5_000_000); err != nil {
		t.Fatalf("expected deadline registration to succeed, got %v", err)
	}

	if got := conns.Load(); got != 3 {
		t.Fatalf("expected 3 separate socket connections, got %d", got)
	}

	msg0 := <-received
	msg1 := <-received
	msg2 := <-received
	if strings.Contains(msg0, "deadline_ns") || strings.Contains(msg1, "deadline_ns") {
		t.Fatalf("non-deadline registration included deadline_ns: %q / %q", msg0, msg1)
	}
	var parsed map[string]map[string]any
	if err := json.Unmarshal([]byte(msg2), &parsed); err != nil {
		t.Fatalf("unmarshal msg2: %v", err)
	}
	if parsed["register"]["deadline_ns"] != float64(5_000_000) {
		t.Fatalf("expected deadline_ns=5000000 in %q", msg2)
	}
}
