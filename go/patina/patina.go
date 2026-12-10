// Package patina is Patina's SDK for Go: invariants, coverage sites, fault points, knobs and
// marks, reported to a Patina run through one reserved system call. Pure Go: no cgo, no build
// tag. Outside Patina the kernel answers the call ENOSYS; the first call learns that, and
// from then on every method is a load and a branch, so code ships the SDK unconditionally.
//
// Sites are declared once, as package-level values, so a run knows every site before main
// runs, whether or not it is ever reached:
//
//	var sorted = patina.Always("ledger-sorted")
//	var retried = patina.Sometimes("request-retried")
//	var dropFlush = patina.Buggify("flush-early-drop")
//
//	func settle(l []int) {
//		if dropFlush.Fires() {
//			return
//		}
//		sorted.Check(slices.IsSorted(l), "len ", len(l))
//	}
//
// Under Patina an Always that sees false ends the run with outcome violation and the message
// "label: detail". A passing check reports only the first time it is evaluated in a process (a
// Sometimes also the first time it holds), so a passing check costs one load. A fault point
// fires only with `patina run --faults buggify`, on evaluations chosen by the seed and its label
// alone; `--fault buggify:LABEL=PERMILLE` forces one point's rate.
//
// The wire is documented in sdk/c/patina.h of the Patina repository.
package patina

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"
)

const (
	sysPatina    = 0x7061
	version      = 1
	helloBuggify = 1 << 16

	opHello    = 1
	opAssert   = 2
	opBuggify  = 3
	opKnob     = 4
	opDelay    = 5
	opMark     = 6
	opDeclare  = 7
	opControl  = 10
	opEvent    = 11
	opRegister = 12

	kindAlways    = 1
	kindSometimes = 2
	kindReachable = 3
	kindBuggify   = 4
	kindKnob      = 5
	kindDelay     = 6
	kindUnreach   = 7
	kindEvent     = 8
	kindDeadline  = 9

	never    = 2
	hdrLen   = 32
	labelMax = 255
	textMax  = 4096

	// Site state bits: reported evaluated, reported held, never fires.
	bitEval  = 1
	bitHeld  = 2
	bitQuiet = 4
	bitAll   = bitEval | bitHeld | bitQuiet

	hypSocketTimeout = 2 * time.Second
)

// state: 0 not asked; else stAsked plus stOn (under Patina), stBuggify, and stHyp.
var state atomic.Uint32

const (
	stAsked   = 1
	stOn      = 2
	stBuggify = 4
	stHyp     = 8
)

var (
	// ErrRegistrationConflict is returned when an inline rule id is re-registered with a
	// different kind or deadline bound.
	ErrRegistrationConflict = errors.New("patina: conflicting inline rule registration")
	// ErrInvalidDeadline is returned when a deadline duration is <= 0.
	ErrInvalidDeadline = errors.New("patina: deadline duration must be positive")
	// ErrRigRejected is returned when the HYP_RIG_SOCKET peer rejects a request.
	ErrRigRejected = errors.New("patina: rig socket rejected request")
)

type regEntry struct {
	kind       string
	deadlineNs int64
}

type regCache struct {
	mu      sync.Mutex
	entries map[string]regEntry
}

func newRegCache() *regCache {
	return &regCache{entries: map[string]regEntry{}}
}

// check returns (alreadyRegistered, err). err is ErrRegistrationConflict on mismatch.
func (c *regCache) check(id string, e regEntry) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	prev, ok := c.entries[id]
	if !ok {
		return false, nil
	}
	if prev != e {
		return false, ErrRegistrationConflict
	}
	return true, nil
}

func (c *regCache) insertAfterAck(id string, e regEntry) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if prev, ok := c.entries[id]; ok {
		if prev != e {
			return ErrRegistrationConflict
		}
		return nil
	}
	c.entries[id] = e
	return nil
}

var (
	hypOnce       sync.Once
	hypSocketPath string
	globalRegs    = newRegCache()
)

func probeHyp() bool {
	hypOnce.Do(func() {
		if path := os.Getenv("HYP_RIG_SOCKET"); path != "" {
			if _, err := os.Stat(path); err == nil {
				hypSocketPath = path
			}
		}
	})
	return hypSocketPath != ""
}

type hypReply struct {
	Accepted bool   `json:"accepted"`
	Error    string `json:"error"`
}

func hypSendTo(path string, v any) error {
	if path == "" {
		return errors.New("patina: HYP_RIG_SOCKET not configured")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')

	conn, err := net.DialTimeout("unix", path, hypSocketTimeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(hypSocketTimeout))

	if _, err := conn.Write(b); err != nil {
		return err
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return err
	}
	var reply hypReply
	if err := json.Unmarshal(line, &reply); err != nil {
		return fmt.Errorf("%w: %v", ErrRigRejected, err)
	}
	if reply.Error != "" || !reply.Accepted {
		return fmt.Errorf("%w: %s", ErrRigRejected, reply.Error)
	}
	return nil
}

func hypSend(v any) error {
	return hypSendTo(hypSocketPath, v)
}

func sys(op uintptr, b []byte) int64 {
	var p unsafe.Pointer
	if len(b) > 0 {
		p = unsafe.Pointer(&b[0])
	}
	r, _, errno := syscall.Syscall(sysPatina, op, uintptr(p), uintptr(len(b)))
	if errno != 0 {
		return -int64(errno)
	}
	return int64(r)
}

func get() uint32 {
	if s := state.Load(); s != 0 {
		return s
	}
	r := sys(opHello, nil)
	ok := r >= 0 && r&0xffff == version
	if r >= 0 && !ok {
		fmt.Fprintln(os.Stderr, "patina: unknown SDK protocol version; the SDK is inert")
	}
	s := uint32(stAsked)
	if ok {
		s |= stOn
		if r&helloBuggify != 0 {
			s |= stBuggify
		}
	} else if probeHyp() {
		s |= stHyp
	}
	state.Store(s)
	return s
}

// IsSimulated reports whether the process runs under Patina or HYP_RIG_SOCKET.
func IsSimulated() bool { return get()&(stOn|stHyp) != 0 }

// call sends one payload; a is the header's first word, read back on success (a knob).
func call(op uintptr, kind uint8, cond bool, label, text string, a, b, c int64) (int64, int64) {
	if len(label) > labelMax {
		label = label[:labelMax]
	}
	if len(text) > textMax {
		// Cut on a character boundary, as the report shows it.
		n := textMax
		for n > 0 && !utf8.RuneStart(text[n]) {
			n--
		}
		text = text[:n]
	}
	buf := make([]byte, hdrLen+len(label)+len(text))
	buf[0] = kind
	if cond {
		buf[1] = 1
	}
	binary.LittleEndian.PutUint16(buf[2:], uint16(len(label)))
	binary.LittleEndian.PutUint32(buf[4:], uint32(len(text)))
	binary.LittleEndian.PutUint64(buf[8:], uint64(a))
	binary.LittleEndian.PutUint64(buf[16:], uint64(b))
	binary.LittleEndian.PutUint64(buf[24:], uint64(c))
	copy(buf[hdrLen:], label)
	copy(buf[hdrLen+len(label):], text)
	r := sys(op, buf)
	return r, int64(binary.LittleEndian.Uint64(buf[8:]))
}

// sdkPackage is this package's import path, which its frames' function names start with.
const sdkPackage = "github.com/JacobHayes/patina/go/patina"

type site struct {
	label string
	bits  atomic.Uint32
}

func (s *site) declare(kind uint8, label string) {
	if label == "" || len(label) > labelMax || !utf8.ValidString(label) {
		panic(fmt.Sprintf("patina: site label %q must be 1 to %d bytes of UTF-8", label, labelMax))
	}
	s.label = label
	if get()&stOn == 0 {
		s.bits.Store(bitAll)
		return
	}
	// The declaration is the first frame outside this package.
	where := ""
	pcs := make([]uintptr, 16)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for {
		f, more := frames.Next()
		if !strings.HasPrefix(f.Function, sdkPackage+".") {
			where = fmt.Sprintf("%s:%d", f.File, f.Line)
			break
		}
		if !more {
			break
		}
	}
	call(opDeclare, kind, false, label, where, 0, 0, 0)
}

// report sends a check. detail is formatted here, only for a failure, and never retained, so
// a caller's variadic slice stays on its stack.
func (s *site) report(kind uint8, cond bool, detail []any) {
	if get()&stOn == 0 {
		s.bits.Store(bitAll)
		return
	}
	b := uint32(bitEval)
	if cond {
		b |= bitHeld
	}
	s.bits.Or(b)
	text := ""
	if !cond && len(detail) > 0 {
		text = fmt.Sprint(detail...)
	}
	call(opAssert, kind, cond, s.label, text, 0, 0, 0)
}

func (s *site) point(op uintptr, kind uint8, a int64) bool {
	if s.bits.Load()&bitQuiet != 0 {
		return false
	}
	if get()&stBuggify == 0 {
		s.bits.Store(bitAll)
		return false
	}
	r, _ := call(op, kind, false, s.label, "", a, 0, 0)
	if r == never {
		s.bits.Or(bitQuiet)
	}
	return r == 1
}

// AlwaysSite is an invariant: its condition must hold every time it is checked.
type AlwaysSite struct{ site }

// Always declares an invariant site. Call it once per label, at package level.
//
//go:noinline
func Always(label string) *AlwaysSite {
	a := &AlwaysSite{}
	a.declare(kindAlways, label)
	return a
}

// Check reports cond and returns it. Under Patina a false cond ends the run as a violation;
// detail, formatted as fmt.Sprint does and only on a failure, names the failing instance.
func (a *AlwaysSite) Check(cond bool, detail ...any) bool {
	if !cond || a.bits.Load()&bitEval == 0 {
		a.slow(cond, detail)
	}
	return cond
}

// slow keeps Check small enough to inline.
//
//go:noinline
func (a *AlwaysSite) slow(cond bool, detail []any) { a.report(kindAlways, cond, detail) }

// UnreachableSite is a point that must not be reached. A run that never reaches it is not
// reported as unmet.
type UnreachableSite struct{ site }

// Unreachable declares a point that must not be reached. Call it once per label, at package
// level.
//
//go:noinline
func Unreachable(label string) *UnreachableSite {
	u := &UnreachableSite{}
	u.declare(kindUnreach, label)
	return u
}

// Reached reports that the point was reached: under Patina the run ends as a violation with
// "label: detail", detail formatted as fmt.Sprint does.
func (u *UnreachableSite) Reached(detail ...any) { u.report(kindUnreach, false, detail) }

// SometimesSite is a coverage oracle: its condition should hold on some runs.
type SometimesSite struct{ site }

// Sometimes declares a coverage site. Call it once per label, at package level.
//
//go:noinline
func Sometimes(label string) *SometimesSite {
	s := &SometimesSite{}
	s.declare(kindSometimes, label)
	return s
}

// Check notes the site evaluated, and held when cond is true. It returns cond.
func (s *SometimesSite) Check(cond bool) bool {
	if b := s.bits.Load(); b&bitEval == 0 || cond && b&bitHeld == 0 {
		s.slow(cond)
	}
	return cond
}

//go:noinline
func (s *SometimesSite) slow(cond bool) { s.report(kindSometimes, cond, nil) }

// ReachableSite is a coverage oracle for a point some run should reach.
type ReachableSite struct{ site }

// Reachable declares a reachability site. Call it once per label, at package level.
//
//go:noinline
func Reachable(label string) *ReachableSite {
	r := &ReachableSite{}
	r.declare(kindReachable, label)
	return r
}

// Hit notes the site reached.
func (r *ReachableSite) Hit() {
	if r.bits.Load()&bitEval == 0 {
		r.report(kindReachable, true, nil)
	}
}

// BuggifySite is a fault point: a path the program can take, taken on seed-chosen evaluations.
type BuggifySite struct{ site }

// Buggify declares a fault point. Call it once per label, at package level.
//
//go:noinline
func Buggify(label string) *BuggifySite {
	b := &BuggifySite{}
	b.declare(kindBuggify, label)
	return b
}

// Fires reports whether the point fires on this evaluation at the run's default rate. Outside
// Patina, and in a run without the buggify class, it never does.
func (b *BuggifySite) Fires() bool { return b.point(opBuggify, kindBuggify, -1) }

// DelaySite sleeps a seeded virtual time on seed-chosen evaluations.
type DelaySite struct{ site }

// Delay declares a delay point. Call it once per label, at package level.
//
//go:noinline
func Delay(label string) *DelaySite {
	d := &DelaySite{}
	d.declare(kindDelay, label)
	return d
}

// Delay sleeps a seeded virtual time (never real time) when the point fires, between 1 ms and
// maxNs nanoseconds (0: 5 s), and reports whether it did.
func (d *DelaySite) Delay(maxNs int64) bool { return d.point(opDelay, kindDelay, maxNs) }

// KnobSite is a tunable a run sets within bounds, so each seed explores a configuration.
type KnobSite struct {
	site
	def, low, high int64
}

// Knob declares a tunable whose value is def outside Patina or without the buggify class and, with
// it, a seed-chosen value in [low, high] for an active point. Call it once per label, at
// package level.
//
//go:noinline
func Knob(label string, def, low, high int64) *KnobSite {
	k := &KnobSite{def: def, low: low, high: high}
	k.declare(kindKnob, label)
	return k
}

// Value is the knob's value for this run.
func (k *KnobSite) Value() int64 {
	if get()&stBuggify == 0 {
		return k.def
	}
	r, v := call(opKnob, kindKnob, false, k.label, "", k.def, k.low, k.high)
	if r != 0 {
		return k.def
	}
	return v
}

// Mark names a point in the run's log.
func Mark(label string) {
	if get()&stOn != 0 {
		call(opMark, kindReachable, false, label, "", 0, 0, 0)
	}
}

// Control makes a control call in a run with several machines, e.g. Control("partition a b"),
// with the words of patina ctl: nil, or the errno Patina answered (EPERM outside main, ENOENT
// for an unknown machine, EINVAL for other words, EALREADY or EAGAIN for a machine in the wrong
// state), or ENOSYS outside Patina. Control("settle") ends the seed's faults and returns once
// every machine is ready again; a signal that interrupts its wait does not end it.
func Control(words string) error {
	if get()&stOn == 0 {
		return syscall.ENOSYS
	}
	if len(words) == 0 || len(words) > textMax {
		return syscall.EINVAL
	}
	for {
		r := sys(opControl, []byte(words))
		// EINTR: a signal ended settle's wait; ask again.
		if r == -int64(syscall.EINTR) {
			continue
		}
		if r < 0 {
			return syscall.Errno(-r)
		}
		return nil
	}
}

// Attrs is a set of typed event attributes (string, int/int64, bool).
type Attrs map[string]any

func buildRegisterBody(id, kind string, deadlineNs int64) map[string]any {
	body := map[string]any{
		"id":   id,
		"kind": kind,
	}
	if kind == "deadline" {
		body["deadline_ns"] = deadlineNs
	}
	return body
}

func registerInlineWith(cache *regCache, sendHyp func(any) error, s uint32, id, kind string, wireKind uint8, deadlineNs int64) error {
	if kind == "deadline" && deadlineNs <= 0 {
		return ErrInvalidDeadline
	}
	if s&(stOn|stHyp) == 0 {
		return nil
	}
	normNs := int64(0)
	if kind == "deadline" {
		normNs = deadlineNs
	}
	entry := regEntry{kind: kind, deadlineNs: normNs}
	if hit, err := cache.check(id, entry); err != nil {
		return err
	} else if hit {
		return nil
	}
	body := buildRegisterBody(id, kind, normNs)
	if s&stOn != 0 {
		payload, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r, _ := call(opRegister, wireKind, false, id, string(payload), normNs, 0, 0)
		if r != 0 {
			return syscall.Errno(-r)
		}
		return cache.insertAfterAck(id, entry)
	}
	if s&stHyp != 0 {
		if err := sendHyp(map[string]any{"register": body}); err != nil {
			return err
		}
		return cache.insertAfterAck(id, entry)
	}
	return nil
}

func registerInline(id, kind string, wireKind uint8, deadlineNs int64) error {
	return registerInlineWith(globalRegs, hypSend, get(), id, kind, wireKind, deadlineNs)
}

func emitEvent(wireKind uint8, cond bool, eventType string, attrs Attrs) {
	s := get()
	if s&(stOn|stHyp) == 0 {
		return
	}
	if attrs == nil {
		attrs = Attrs{}
	}
	if s&stOn != 0 {
		payload, _ := json.Marshal(attrs)
		call(opEvent, wireKind, cond, eventType, string(payload), 0, 0, 0)
	} else if s&stHyp != 0 {
		_ = hypSend(map[string]any{
			"event": map[string]any{
				"type":  eventType,
				"attrs": attrs,
			},
		})
	}
}

// Emit sends a typed event (string, int/int64, bool attributes) to Patina or HYP_RIG_SOCKET.
func Emit(eventType string, attrs Attrs) {
	emitEvent(kindEvent, true, eventType, attrs)
}

func cloneWithCond(attrs Attrs, cond bool) Attrs {
	out := make(Attrs, len(attrs)+1)
	for k, v := range attrs {
		out[k] = v
	}
	out["hyp.cond"] = cond
	return out
}

// AssertAlways registers an inline `always` rule and emits its event.
func AssertAlways(id string, cond bool, attrs Attrs) {
	_ = registerInline(id, "always", kindAlways, 0)
	emitEvent(kindAlways, cond, id, cloneWithCond(attrs, cond))
}

// AssertSometimes registers an inline `sometimes` rule and emits its event.
func AssertSometimes(id string, cond bool, attrs Attrs) {
	_ = registerInline(id, "sometimes", kindSometimes, 0)
	emitEvent(kindSometimes, cond, id, cloneWithCond(attrs, cond))
}

// AssertUnreachable registers an inline `unreachable` rule and emits its event.
func AssertUnreachable(id string, attrs Attrs) {
	_ = registerInline(id, "unreachable", kindUnreach, 0)
	emitEvent(kindUnreach, false, id, attrs)
}

// Deadline tracks an inline deadline rule.
type Deadline struct {
	id         string
	deadlineNs int64
}

// TryNewDeadline creates a deadline with bound d, returning ErrInvalidDeadline if d <= 0.
func TryNewDeadline(id string, d time.Duration) (*Deadline, error) {
	if d <= 0 {
		return nil, ErrInvalidDeadline
	}
	return &Deadline{id: id, deadlineNs: d.Nanoseconds()}, nil
}

// NewDeadline creates a deadline with bound d, panicking if d <= 0.
func NewDeadline(id string, d time.Duration) *Deadline {
	dl, err := TryNewDeadline(id, d)
	if err != nil {
		panic(err)
	}
	return dl
}

// DeadlineHandle tracks an active deadline instance.
type DeadlineHandle struct {
	id  string
	key string
}

// Start registers the deadline rule and emits `<id>.start` with `key`.
func (d *Deadline) Start(key string) *DeadlineHandle {
	_ = registerInline(d.id, "deadline", kindDeadline, d.deadlineNs)
	emitEvent(kindDeadline, true, d.id+".start", Attrs{"key": key})
	return &DeadlineHandle{id: d.id, key: key}
}

// Done emits `<id>.done` with `key`.
func (h *DeadlineHandle) Done() {
	emitEvent(kindDeadline, true, h.id+".done", Attrs{"key": h.key})
}
