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
		Routes:      []RouteConfig{{Name: "db", Target: upstream.URL}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		eng.HandleProxy("db", "/write", w, r)
	}))
	defer trap.Close()

	// Test 1: Pause REQUEST -> Deliver, then pause RESPONSE after DB commit -> TCP RST!
	errCh := make(chan error, 1)
	go func() {
		_, err := http.Post(trap.URL, "application/json", strings.NewReader(`{"amount":500}`))
		errCh <- err
	}()

	// Wait for REQUEST breakpoint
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

	// Wait for RESPONSE breakpoint (DB has already committed!)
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

	clientErr := <-errCh
	if clientErr == nil {
		t.Fatal("expected client error after post-commit TCP RST")
	}
	if dbCommits.Load() != 1 {
		t.Fatalf("expected 1 DB commit before RST, got %d", dbCommits.Load())
	}

	// Test 2: Custom modified response
	go func() {
		// Wait for paused REQUEST and RESPONSE
		for i := 0; i < 100; i++ {
			snap := eng.Snapshot()
			pending := snap["pending"].([]*PendingFrame)
			for _, f := range pending {
				if f.Phase == PhaseRequest {
					eng.Decide(f.ID, Decision{Action: ActionDeliver})
				} else if f.Phase == PhaseResponse {
					eng.Decide(f.ID, Decision{Action: ActionDeliver, CustomBody: `{"injected":"stale"}`})
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	resp, err := http.Post(trap.URL, "application/json", strings.NewReader(`{"read":1}`))
	if err != nil {
		t.Fatalf("unexpected error on custom deliver: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(b) != `{"injected":"stale"}` {
		t.Fatalf("expected custom body, got %q", string(b))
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
