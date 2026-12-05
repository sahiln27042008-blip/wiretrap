package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sahiln27042008-blip/wiretrap/internal/link"
)

type Phase string

const (
	PhaseRequest  Phase = "REQUEST"
	PhaseResponse Phase = "RESPONSE"
)

type ActionKind string

const (
	ActionDeliver             ActionKind = "deliver"
	ActionDrop                ActionKind = "drop"
	ActionReset               ActionKind = "rst"
	ActionInject503           ActionKind = "inject_503"
	ActionDuplicate           ActionKind = "duplicate"
	ActionDuplicateConcurrent ActionKind = "duplicate_concurrent"
	ActionServeStale          ActionKind = "serve_stale"
)

type Decision struct {
	Action              ActionKind        `json:"action"`
	DelayMs             int               `json:"delayMs,omitempty"`
	CustomStatus        int               `json:"customStatus,omitempty"`
	CustomBody          string            `json:"customBody,omitempty"`
	StripHeaders        []string          `json:"stripHeaders,omitempty"`
	DuplicateN          int               `json:"duplicateN,omitempty"`
	SetHeaders          map[string]string `json:"setHeaders,omitempty"`
	ThrottleBytesPerSec int               `json:"throttleBytesPerSec,omitempty"`
	TruncateBytes       int               `json:"truncateBytes,omitempty"`
	CacheStale          bool              `json:"cacheStale,omitempty"`
}

type BreakpointRule struct {
	ID           string `json:"id"`
	Route        string `json:"route"`        // "" = any
	Phase        Phase  `json:"phase"`        // "" = any
	Method       string `json:"method"`       // "" = any (e.g. POST, DELETE)
	PathContains string `json:"pathContains"` // "" = any (e.g. /charge)
	Enabled      bool   `json:"enabled"`
}

type StaleEntry struct {
	Key       string `json:"key"`
	Status    int    `json:"status"`
	Body      string `json:"body"`
	CachedAt  int64  `json:"cachedAt"`
}

type PendingFrame struct {
	ID          string            `json:"id"`
	Seq         int64             `json:"seq"`
	Route       string            `json:"route"`
	Phase       Phase             `json:"phase"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	Status      int               `json:"status,omitempty"`
	Headers     map[string]string `json:"headers"`
	BodyPreview string            `json:"bodyPreview"`
	CreatedAtMs int64             `json:"createdAtMs"`
	decideCh    chan Decision
}

type TraceEvent struct {
	Seq            int64             `json:"seq"`
	TimestampMs    int64             `json:"timestampMs"`
	Route          string            `json:"route"`
	Phase          Phase             `json:"phase"`
	Method         string            `json:"method"`
	Path           string            `json:"path"`
	Status         int               `json:"status,omitempty"`
	IdempotencyKey string            `json:"idempotencyKey,omitempty"`
	Action         ActionKind        `json:"action"`
	DelayMs        int               `json:"delayMs,omitempty"`
	LinkProfile    string            `json:"linkProfile"`
	BadLinkState   bool              `json:"badLinkState"`
	Headers        map[string]string `json:"headers,omitempty"`
}

type RouteConfig struct {
	Name   string `json:"name"`
	Target string `json:"target"`
}

type EngineConfig struct {
	Mode        string        `json:"mode"` // "interactive" | "auto"
	Seed        uint32        `json:"seed"`
	LinkProfile string        `json:"linkProfile"`
	TracePath   string        `json:"tracePath"`
	Routes      []RouteConfig `json:"routes"`
}

type Engine struct {
	mu              sync.Mutex
	cfg             EngineConfig
	targets         map[string]*url.URL
	linkSim         *link.Simulator
	pending         map[string]*PendingFrame
	pendingList     []*PendingFrame
	trace           []TraceEvent
	breakpointRules []BreakpointRule
	staleCache      map[string]StaleEntry
	seq             atomic.Int64
	client          *http.Client
	traceFile       *os.File
	sseClients      map[chan string]struct{}
	autoRules       map[string]Decision
}

func NewEngine(cfg EngineConfig) (*Engine, error) {
	if cfg.Mode == "" {
		cfg.Mode = "interactive"
	}
	if cfg.Seed == 0 {
		cfg.Seed = 42
	}
	if cfg.LinkProfile == "" {
		cfg.LinkProfile = "fiber-healthy"
	}
	prof, ok := link.Presets[cfg.LinkProfile]
	if !ok {
		prof = link.Presets["fiber-healthy"]
	}

	targets := make(map[string]*url.URL)
	for _, r := range cfg.Routes {
		u, err := url.Parse(r.Target)
		if err != nil {
			return nil, fmt.Errorf("invalid target for route %s: %w", r.Name, err)
		}
		targets[r.Name] = u
	}

	var tf *os.File
	if cfg.TracePath != "" {
		var err error
		tf, err = os.OpenFile(cfg.TracePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return nil, err
		}
	}

	return &Engine{
		cfg:        cfg,
		targets:    targets,
		linkSim:    link.NewSimulator(prof, cfg.Seed),
		pending:    make(map[string]*PendingFrame),
		staleCache: make(map[string]StaleEntry),
		sseClients: make(map[chan string]struct{}),
		autoRules:  make(map[string]Decision),
		traceFile:  tf,
		client: &http.Client{
			Timeout: 60 * time.Second,
		},
	}, nil
}

func (e *Engine) Close() {
	if e.traceFile != nil {
		_ = e.traceFile.Close()
	}
}

func (e *Engine) UpsertRoute(name, target string) error {
	name = strings.TrimSpace(name)
	target = strings.TrimSpace(target)
	if name == "" || target == "" {
		return fmt.Errorf("route name and target are required")
	}
	u, err := url.Parse(target)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.targets[name] = u
	e.broadcastLocked("state_change")
	e.mu.Unlock()
	return nil
}

func (e *Engine) DeleteRoute(name string) {
	e.mu.Lock()
	delete(e.targets, name)
	e.broadcastLocked("state_change")
	e.mu.Unlock()
}

func (e *Engine) AddBreakpointRule(rule BreakpointRule) {
	e.mu.Lock()
	if rule.ID == "" {
		rule.ID = fmt.Sprintf("bp-%d", time.Now().UnixNano())
	}
	rule.Method = strings.ToUpper(strings.TrimSpace(rule.Method))
	rule.Enabled = true
	e.breakpointRules = append(e.breakpointRules, rule)
	e.broadcastLocked("state_change")
	e.mu.Unlock()
}

func (e *Engine) DeleteBreakpointRule(id string) {
	e.mu.Lock()
	out := e.breakpointRules[:0]
	for _, r := range e.breakpointRules {
		if r.ID != id {
			out = append(out, r)
		}
	}
	e.breakpointRules = out
	e.broadcastLocked("state_change")
	e.mu.Unlock()
}

func (e *Engine) ClearStaleCache() {
	e.mu.Lock()
	e.staleCache = make(map[string]StaleEntry)
	e.broadcastLocked("state_change")
	e.mu.Unlock()
}

func (e *Engine) SetSeed(seed uint32) {
	e.mu.Lock()
	e.cfg.Seed = seed
	prof, ok := link.Presets[e.cfg.LinkProfile]
	if !ok {
		prof = link.Presets["fiber-healthy"]
	}
	e.linkSim = link.NewSimulator(prof, seed)
	e.broadcastLocked("state_change")
	e.mu.Unlock()
}

func (e *Engine) SetMode(mode string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg.Mode = mode
	if mode == "auto" {
		for id, f := range e.pending {
			select {
			case f.decideCh <- Decision{Action: ActionDeliver}:
			default:
			}
			delete(e.pending, id)
		}
		e.pendingList = nil
	}
	e.broadcastLocked("state_change")
}

func (e *Engine) SetLinkProfile(name string) bool {
	prof, ok := link.Presets[name]
	if !ok {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg.LinkProfile = name
	e.linkSim = link.NewSimulator(prof, e.cfg.Seed)
	e.broadcastLocked("state_change")
	return true
}

func (e *Engine) SetAutoRule(route string, phase Phase, d Decision) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.autoRules[route+":"+string(phase)] = d
}

func (e *Engine) ClearAutoRules() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.autoRules = make(map[string]Decision)
}

func (e *Engine) Decide(id string, d Decision) bool {
	e.mu.Lock()
	f, ok := e.pending[id]
	if ok {
		delete(e.pending, id)
		filtered := e.pendingList[:0]
		for _, item := range e.pendingList {
			if item.ID != id {
				filtered = append(filtered, item)
			}
		}
		e.pendingList = filtered
	}
	e.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case f.decideCh <- d:
	default:
	}
	e.broadcast("decided")
	return true
}

func (e *Engine) Snapshot() map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	routes := make([]RouteConfig, 0, len(e.targets))
	for k, u := range e.targets {
		routes = append(routes, RouteConfig{Name: k, Target: u.String()})
	}
	staleList := make([]StaleEntry, 0, len(e.staleCache))
	for _, v := range e.staleCache {
		staleList = append(staleList, v)
	}
	return map[string]any{
		"mode":            e.cfg.Mode,
		"seed":            e.cfg.Seed,
		"linkProfile":     e.cfg.LinkProfile,
		"badLink":         e.linkSim.InBad,
		"routes":          routes,
		"breakpointRules": e.breakpointRules,
		"staleCache":      staleList,
		"pending":         e.pendingList,
		"trace":           e.trace,
	}
}

func (e *Engine) broadcast(event string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.broadcastLocked(event)
}

func (e *Engine) broadcastLocked(event string) {
	for ch := range e.sseClients {
		select {
		case ch <- event:
		default:
		}
	}
}

func (e *Engine) SubscribeSSE() (chan string, func()) {
	ch := make(chan string, 16)
	e.mu.Lock()
	e.sseClients[ch] = struct{}{}
	e.mu.Unlock()
	return ch, func() {
		e.mu.Lock()
		delete(e.sseClients, ch)
		e.mu.Unlock()
	}
}

func (e *Engine) recordTrace(ev TraceEvent) {
	e.mu.Lock()
	e.trace = append(e.trace, ev)
	if len(e.trace) > 500 {
		e.trace = e.trace[len(e.trace)-500:]
	}
	if e.traceFile != nil {
		if b, err := json.Marshal(ev); err == nil {
			_, _ = e.traceFile.Write(append(b, '\n'))
		}
	}
	e.broadcastLocked("trace")
	e.mu.Unlock()
}

func (e *Engine) matchesBreakpointsLocked(route string, phase Phase, method, path string) bool {
	if len(e.breakpointRules) == 0 {
		return true
	}
	anyEnabled := false
	for _, r := range e.breakpointRules {
		if !r.Enabled {
			continue
		}
		anyEnabled = true
		if r.Route != "" && r.Route != route {
			continue
		}
		if r.Phase != "" && r.Phase != phase {
			continue
		}
		if r.Method != "" && r.Method != strings.ToUpper(method) {
			continue
		}
		if r.PathContains != "" && !strings.Contains(path, r.PathContains) {
			continue
		}
		return true
	}
	return !anyEnabled
}

func (e *Engine) awaitDecision(route string, phase Phase, method, path string, status int, hdrs map[string]string, body []byte) (Decision, link.Sample) {
	e.mu.Lock()
	sample := e.linkSim.Step()
	mode := e.cfg.Mode
	autoRule, hasRule := e.autoRules[route+":"+string(phase)]
	shouldPause := mode == "interactive" && e.matchesBreakpointsLocked(route, phase, method, path)
	e.mu.Unlock()

	if !shouldPause {
		if mode == "auto" && hasRule {
			return autoRule, sample
		}
		if mode == "auto" && sample.Drop {
			return Decision{Action: ActionDrop, DelayMs: sample.DelayMs}, sample
		}
		return Decision{Action: ActionDeliver, DelayMs: sample.DelayMs}, sample
	}

	seq := e.seq.Add(1)
	id := fmt.Sprintf("frame-%d", seq)
	preview := string(body)
	if len(preview) > 2048 {
		preview = preview[:2048] + "...(truncated)"
	}
	frame := &PendingFrame{
		ID:          id,
		Seq:         seq,
		Route:       route,
		Phase:       phase,
		Method:      method,
		Path:        path,
		Status:      status,
		Headers:     hdrs,
		BodyPreview: preview,
		CreatedAtMs: time.Now().UnixMilli(),
		decideCh:    make(chan Decision, 1),
	}

	e.mu.Lock()
	e.pending[id] = frame
	e.pendingList = append(e.pendingList, frame)
	e.broadcastLocked("pending")
	e.mu.Unlock()

	d := <-frame.decideCh
	return d, sample
}

func sendTCPReset(w http.ResponseWriter) bool {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return false
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return false
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()
	return true
}

func flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		if len(v) > 0 {
			out[k] = v[0]
		}
	}
	return out
}

func writeThrottled(w http.ResponseWriter, body []byte, bytesPerSec int) {
	if bytesPerSec <= 0 {
		_, _ = w.Write(body)
		return
	}
	flusher, _ := w.(http.Flusher)
	chunk := bytesPerSec / 10
	if chunk < 1 {
		chunk = 1
	}
	interval := time.Second / time.Duration(bytesPerSec/chunk)
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	for i := 0; i < len(body); i += chunk {
		end := i + chunk
		if end > len(body) {
			end = len(body)
		}
		_, _ = w.Write(body[i:end])
		if flusher != nil {
			flusher.Flush()
		}
		if end < len(body) {
			time.Sleep(interval)
		}
	}
}

func (e *Engine) HandleProxy(route string, targetPath string, w http.ResponseWriter, r *http.Request) {
	cacheKey := route + ":" + r.Method + ":" + targetPath
	e.mu.Lock()
	targetURL, ok := e.targets[route]
	profName := e.cfg.LinkProfile
	staleEntry, hasStale := e.staleCache[cacheKey]
	e.mu.Unlock()
	if !ok {
		http.Error(w, fmt.Sprintf("unknown wiretrap route %q", route), http.StatusBadGateway)
		return
	}

	reqBody, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	reqHdrs := flattenHeaders(r.Header)
	idemKey := r.Header.Get("Idempotency-Key")

	// Serve stale cached response if enabled for this route+method+path
	if hasStale && r.Method == http.MethodGet {
		e.recordTrace(TraceEvent{
			Seq:          e.seq.Add(1),
			TimestampMs:  time.Now().UnixMilli(),
			Route:        route,
			Phase:        PhaseResponse,
			Method:       r.Method,
			Path:         targetPath,
			Status:       staleEntry.Status,
			Action:       ActionServeStale,
			LinkProfile:  profName,
		})
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-WireTrap-Stale-Cache", "HIT")
		w.WriteHeader(staleEntry.Status)
		_, _ = w.Write([]byte(staleEntry.Body))
		return
	}

	// Breakpoint 1: Outbound Request
	reqDec, reqSample := e.awaitDecision(route, PhaseRequest, r.Method, targetPath, 0, reqHdrs, reqBody)
	e.recordTrace(TraceEvent{
		Seq:            e.seq.Add(1),
		TimestampMs:    time.Now().UnixMilli(),
		Route:          route,
		Phase:          PhaseRequest,
		Method:         r.Method,
		Path:           targetPath,
		IdempotencyKey: idemKey,
		Action:         reqDec.Action,
		DelayMs:        reqDec.DelayMs,
		LinkProfile:    profName,
		BadLinkState:   reqSample.BadLink,
		Headers:        reqHdrs,
	})

	if reqDec.DelayMs > 0 {
		time.Sleep(time.Duration(reqDec.DelayMs) * time.Millisecond)
	}
	switch reqDec.Action {
	case ActionReset:
		if !sendTCPReset(w) {
			http.Error(w, "wiretrap: reset", http.StatusBadGateway)
		}
		return
	case ActionDrop:
		<-r.Context().Done()
		return
	case ActionInject503:
		http.Error(w, "wiretrap: injected 503 Service Unavailable", http.StatusServiceUnavailable)
		return
	}

	forwardBody := reqBody
	if reqDec.CustomBody != "" {
		forwardBody = []byte(reqDec.CustomBody)
	}

	buildReq := func() (*http.Request, error) {
		u := *targetURL
		u.Path = targetPath
		u.RawQuery = r.URL.RawQuery
		upReq, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), bytes.NewReader(forwardBody))
		if err != nil {
			return nil, err
		}
		for k, vals := range r.Header {
			skip := false
			for _, sk := range reqDec.StripHeaders {
				if http.CanonicalHeaderKey(sk) == http.CanonicalHeaderKey(k) {
					skip = true
					break
				}
			}
			if !skip {
				for _, v := range vals {
					upReq.Header.Add(k, v)
				}
			}
		}
		for k, v := range reqDec.SetHeaders {
			upReq.Header.Set(k, v)
		}
		return upReq, nil
	}

	var resp *http.Response
	var respBody []byte

	if reqDec.Action == ActionDuplicateConcurrent {
		n := reqDec.DuplicateN
		if n < 2 {
			n = 2
		}
		startGate := make(chan struct{})
		var wg sync.WaitGroup
		var firstMu sync.Mutex
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				upReq, err := buildReq()
				if err != nil {
					return
				}
				<-startGate
				r2, err := e.client.Do(upReq)
				if err != nil {
					return
				}
				b2, _ := io.ReadAll(r2.Body)
				_ = r2.Body.Close()
				firstMu.Lock()
				if resp == nil {
					resp = r2
					respBody = b2
				}
				firstMu.Unlock()
			}()
		}
		close(startGate)
		wg.Wait()
		if resp == nil {
			http.Error(w, "upstream error during concurrent replay", http.StatusBadGateway)
			return
		}
	} else {
		upstreamCount := 1
		if reqDec.Action == ActionDuplicate && reqDec.DuplicateN > 1 {
			upstreamCount = reqDec.DuplicateN
		}
		for i := 0; i < upstreamCount; i++ {
			upReq, err := buildReq()
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			var doErr error
			resp, doErr = e.client.Do(upReq)
			if doErr != nil {
				http.Error(w, fmt.Sprintf("upstream error: %v", doErr), http.StatusBadGateway)
				return
			}
			respBody, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
	}

	respHdrs := flattenHeaders(resp.Header)

	// Breakpoint 2: Inbound Response (post-commit!)
	respDec, respSample := e.awaitDecision(route, PhaseResponse, r.Method, targetPath, resp.StatusCode, respHdrs, respBody)
	e.recordTrace(TraceEvent{
		Seq:            e.seq.Add(1),
		TimestampMs:    time.Now().UnixMilli(),
		Route:          route,
		Phase:          PhaseResponse,
		Method:         r.Method,
		Path:           targetPath,
		Status:         resp.StatusCode,
		IdempotencyKey: idemKey,
		Action:         respDec.Action,
		DelayMs:        respDec.DelayMs,
		LinkProfile:    profName,
		BadLinkState:   respSample.BadLink,
		Headers:        respHdrs,
	})

	if respDec.CacheStale {
		e.mu.Lock()
		e.staleCache[cacheKey] = StaleEntry{
			Key:      cacheKey,
			Status:   resp.StatusCode,
			Body:     string(respBody),
			CachedAt: time.Now().UnixMilli(),
		}
		e.broadcastLocked("state_change")
		e.mu.Unlock()
	}

	if respDec.DelayMs > 0 {
		time.Sleep(time.Duration(respDec.DelayMs) * time.Millisecond)
	}
	switch respDec.Action {
	case ActionReset:
		if !sendTCPReset(w) {
			http.Error(w, "wiretrap: post-commit reset", http.StatusBadGateway)
		}
		return
	case ActionDrop:
		<-r.Context().Done()
		return
	case ActionInject503:
		http.Error(w, "wiretrap: post-commit injected 503", http.StatusServiceUnavailable)
		return
	}

	outStatus := resp.StatusCode
	if respDec.CustomStatus > 0 {
		outStatus = respDec.CustomStatus
	}
	outBody := respBody
	if respDec.CustomBody != "" {
		outBody = []byte(respDec.CustomBody)
	}
	if respDec.TruncateBytes > 0 && respDec.TruncateBytes < len(outBody) {
		outBody = outBody[:respDec.TruncateBytes]
	}
	for k, vals := range resp.Header {
		if http.CanonicalHeaderKey(k) == "Content-Length" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(outStatus)
	writeThrottled(w, outBody, respDec.ThrottleBytesPerSec)
}
