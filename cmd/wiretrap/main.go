package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/sahiln27042008-blip/wiretrap/internal/proxy"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9000", "Listen address for WireTrap control plane and /trap/<route>/...")
	mode := flag.String("mode", "interactive", "Mode: interactive | auto")
	seed := flag.Uint("seed", 42, "Deterministic PRNG seed")
	linkProfile := flag.String("link", "fiber-healthy", "Link profile preset")
	routesFlag := flag.String("routes", "", "Comma-separated name=url pairs, e.g. db=http://127.0.0.1:3001,stripe=http://127.0.0.1:3002")
	tracePath := flag.String("trace", "wiretrap-trace.jsonl", "JSONL flight recorder output path")
	uiPath := flag.String("ui", "", "Optional path to custom UI index.html")
	flag.Parse()

	var routes []proxy.RouteConfig
	if *routesFlag != "" {
		for _, part := range strings.Split(*routesFlag, ",") {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) == 2 {
				routes = append(routes, proxy.RouteConfig{Name: strings.TrimSpace(kv[0]), Target: strings.TrimSpace(kv[1])})
			}
		}
	}

	eng, err := proxy.NewEngine(proxy.EngineConfig{
		Mode:        *mode,
		Seed:        uint32(*seed),
		LinkProfile: *linkProfile,
		TracePath:   *tracePath,
		Routes:      routes,
	})
	if err != nil {
		log.Fatalf("wiretrap init failed: %v", err)
	}
	defer eng.Close()

	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		p := *uiPath
		if p == "" {
			p = "internal/ui/index.html"
		}
		data, err := os.ReadFile(p)
		if err != nil {
			http.Error(w, "UI file not found: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(eng.Snapshot())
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

	mux.HandleFunc("/api/autorule", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			eng.ClearAutoRules()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		var req struct {
			Route    string         `json:"route"`
			Phase    proxy.Phase    `json:"phase"`
			Decision proxy.Decision `json:"decision"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		eng.SetAutoRule(req.Route, req.Phase, req.Decision)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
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

	log.Printf("WireTrap listening on http://%s (mode=%s, link=%s, seed=%d)", *addr, *mode, *linkProfile, *seed)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
