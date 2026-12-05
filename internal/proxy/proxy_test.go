package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sahiln27042008-blip/wiretrap/internal/link"
)

func TestInteractiveBreakpointsAndPostCommitRST(t *testing.T) {
	var dbCommits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dbCommits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"committed":true}`))
	}))
	defer upstream.Close()

	eng, err := NewEngine(EngineConfig{
		Mode:        "interactive",
		Seed:        42,
		LinkProfile: "fiber-healthy",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	// Dynamic route registration without CLI flags
	if err := eng.UpsertRoute("db", upstream.URL); err != nil {
		t.Fatal(err)
	}

	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		eng.HandleProxy("db", r.URL.Path, w, r)
	}))
	defer trap.Close()

	// Test 1: Pause REQUEST -> Deliver, then pause RESPONSE after DB commit -> TCP RST!
	errCh := make(chan error, 1)
	go func() {
		_, err := http.Post(trap.URL+"/charge", "application/json", strings.NewReader(`{"amount":500}`))
		errCh <- err
	}()

	var reqID string
	for i := 0; i < 50; i++ {
		snap := eng.Snapshot()
		pending := snap["pending"].([]*PendingFrame)
		if len(pending) == 1 && pending[0].Phase == PhaseRequest {
			reqID = pending[0].ID
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if reqID == "" {
		t.Fatal("expected paused REQUEST frame")
	}
	eng.Decide(reqID, Decision{Action: ActionDeliver})

	var respID string
	for i := 0; i < 50; i++ {
		snap := eng.Snapshot()
		pending := snap["pending"].([]*PendingFrame)
		if len(pending) == 1 && pending[0].Phase == PhaseResponse {
			respID = pending[0].ID
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if respID == "" {
		t.Fatal("expected paused RESPONSE frame")
	}
	eng.Decide(respID, Decision{Action: ActionReset})

	if clientErr := <-errCh; clientErr == nil {
		t.Fatal("expected client error after post-commit TCP RST")
	}
	if dbCommits.Load() != 1 {
		t.Fatalf("expected 1 DB commit before RST, got %d", dbCommits.Load())
	}

	// Test 2: Stale-read cache injection + Conditional Breakpoint bypass
	eng.AddBreakpointRule(BreakpointRule{Method: "POST", PathContains: "/charge"})
	// GET /balance should bypass pause queue because rule only matches POST /charge!
	resp, err := http.Get(trap.URL + "/balance")
	if err != nil {
		t.Fatalf("unexpected error on conditional bypass: %v", err)
	}
	_ = resp.Body.Close()

	// Remove rule, cache stale on GET /balance
	eng.DeleteBreakpointRule(eng.Snapshot()["breakpointRules"].([]BreakpointRule)[0].ID)
	go func() {
		for i := 0; i < 100; i++ {
			snap := eng.Snapshot()
			pending := snap["pending"].([]*PendingFrame)
			for _, f := range pending {
				if f.Phase == PhaseRequest {
					eng.Decide(f.ID, Decision{Action: ActionDeliver})
				} else if f.Phase == PhaseResponse {
					eng.Decide(f.ID, Decision{Action: ActionDeliver, CacheStale: true})
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	r2, err := http.Get(trap.URL + "/balance")
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()

	// Next GET /balance must hit stale cache without pausing or hitting upstream!
	before := dbCommits.Load()
	r3, err := http.Get(trap.URL + "/balance")
	if err != nil {
		t.Fatal(err)
	}
	b3, _ := io.ReadAll(r3.Body)
	_ = r3.Body.Close()
	if dbCommits.Load() != before || r3.Header.Get("X-WireTrap-Stale-Cache") != "HIT" || string(b3) != `{"committed":true}` {
		t.Fatalf("expected stale cache HIT, got header=%q body=%q", r3.Header.Get("X-WireTrap-Stale-Cache"), string(b3))
	}

	// Test 3: Concurrent 2x replay
	beforeConcurrent := dbCommits.Load()
	go func() {
		for i := 0; i < 100; i++ {
			snap := eng.Snapshot()
			pending := snap["pending"].([]*PendingFrame)
			for _, f := range pending {
				if f.Phase == PhaseRequest {
					eng.Decide(f.ID, Decision{Action: ActionDuplicateConcurrent, DuplicateN: 2})
				} else if f.Phase == PhaseResponse {
					eng.Decide(f.ID, Decision{Action: ActionDeliver})
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	r4, err := http.Post(trap.URL+"/charge", "application/json", strings.NewReader(`{"amount":100}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = r4.Body.Close()
	if dbCommits.Load()-beforeConcurrent != 2 {
		t.Fatalf("expected 2 concurrent upstream commits, got %d", dbCommits.Load()-beforeConcurrent)
	}
}

func TestMarkovLinkDeterminism(t *testing.T) {
	s1 := link.NewSimulator(link.Presets["wireless-weak"], 42)
	s2 := link.NewSimulator(link.Presets["wireless-weak"], 42)
	for i := 0; i < 50; i++ {
		a := s1.Step()
		b := s2.Step()
		if a != b {
			t.Fatalf("non-deterministic step %d: %+v != %+v", i, a, b)
		}
	}
}
