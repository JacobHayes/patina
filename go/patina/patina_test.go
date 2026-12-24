package patina

import (
	"errors"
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

func TestRegCacheDeduplicatesAndDetectsConflicts(t *testing.T) {
	cache := newRegCache()
	always := regEntry{kind: "always", deadlineNs: 0}
	if hit, err := cache.check("inv.a", always); hit || err != nil {
		t.Fatalf("expected cache miss, got hit=%v err=%v", hit, err)
	}
	if err := cache.insertAfterAck("inv.a", always); err != nil {
		t.Fatalf("unexpected insert error: %v", err)
	}
	if hit, err := cache.check("inv.a", always); !hit || err != nil {
		t.Fatalf("expected cache hit, got hit=%v err=%v", hit, err)
	}
	conflict := regEntry{kind: "deadline", deadlineNs: 1000}
	if _, err := cache.check("inv.a", conflict); !errors.Is(err, ErrRegistrationConflict) {
		t.Fatalf("expected ErrRegistrationConflict, got %v", err)
	}
}
