package main

import (
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/sahiln27042008-blip/wiretrap/internal/nemesis"
	"github.com/sahiln27042008-blip/wiretrap/internal/oracle"
	"github.com/sahiln27042008-blip/wiretrap/internal/proxy"
)

//go:embed ui.html
var embeddedUI []byte

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "Listen address for WireTrap Web Control Plane")
	tracePath := flag.String("trace", "wiretrap-trace.jsonl", "JSONL flight recorder output path")
	pgAddr := flag.String("pg", "127.0.0.1:5432", "Postgres address for Ground-Truth Oracle")
	flag.Parse()

	eng, err := proxy.NewEngine(proxy.EngineConfig{
		Mode:        "interactive",
		Seed:        42,
		LinkProfile: "fiber-healthy",
		TracePath:   *tracePath,
	})
	if err != nil {
		log.Fatalf("wiretrap init failed: %v", err)
	}
	defer eng.Close()

	nem := nemesis.NewController("./skew")
	oracleCfg := oracle.Config{
		Addr:            *pgAddr,
		User:            "wiretrap",
		Database:        "cage",
		InitialExpected: 10000,
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(embeddedUI)
	})

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(eng.Snapshot())
	})

	mux.HandleFunc("/api/routes", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			name := r.URL.Query().Get("name")
			eng.DeleteRoute(name)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		var req struct {
			Name   string `json:"name"`
			Target string `json:"target"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := eng.UpsertRoute(req.Name, req.Target); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	mux.HandleFunc("/api/breakpoints", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			eng.DeleteBreakpointRule(r.URL.Query().Get("id"))
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		var rule proxy.BreakpointRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		eng.AddBreakpointRule(rule)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	mux.HandleFunc("/api/stale", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			eng.ClearStaleCache()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	mux.HandleFunc("/api/seed", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Seed uint32 `json:"seed"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		eng.SetSeed(req.Seed)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	mux.HandleFunc("/api/decide", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID       string         `json:"id"`
			Decision proxy.Decision `json:"decision"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ok := eng.Decide(req.ID, req.Decision)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":%v}`, ok)
	})

	mux.HandleFunc("/api/mode", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		eng.SetMode(req.Mode)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	mux.HandleFunc("/api/link", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			LinkProfile string `json:"linkProfile"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ok := eng.SetLinkProfile(req.LinkProfile)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":%v}`, ok)
	})

	mux.HandleFunc("/api/nemesis/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(nem.Status())
	})

	mux.HandleFunc("/api/nemesis/freeze", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID         string `json:"id"`
			DurationMs int    `json:"durationMs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.DurationMs <= 0 {
			req.DurationMs = 22000
		}
		if err := nem.Freeze(req.ID, time.Duration(req.DurationMs)*time.Millisecond); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	mux.HandleFunc("/api/nemesis/kill", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := nem.Signal(req.ID, "SIGKILL"); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	mux.HandleFunc("/api/nemesis/skew", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Target string `json:"target"`
			SkewMs int64  `json:"skewMs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := nem.SetClockSkew(req.Target, req.SkewMs); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	mux.HandleFunc("/api/oracle", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(oracle.CheckPostgres(oracleCfg))
	})

	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		ch, unsub := eng.SubscribeSSE()
		defer unsub()
		for {
			select {
			case <-r.Context().Done():
				return
			case msg := <-ch:
				_, _ = fmt.Fprintf(w, "data: %s\n\n", msg)
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("/trap/", func(w http.ResponseWriter, r *http.Request) {
		trimmed := strings.TrimPrefix(r.URL.Path, "/trap/")
		parts := strings.SplitN(trimmed, "/", 2)
		route := parts[0]
		targetPath := "/"
		if len(parts) == 2 {
			targetPath = "/" + parts[1]
		}
		eng.HandleProxy(route, targetPath, w, r)
	})

	log.Printf("WireTrap Control Plane listening on http://%s", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
