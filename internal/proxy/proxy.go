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
	ActionDeliver   ActionKind = "deliver"
	ActionDrop      ActionKind = "drop"
	ActionReset     ActionKind = "rst"
	ActionInject503 ActionKind = "inject_503"
	ActionDuplicate ActionKind = "duplicate"
)

type Decision struct {
	Action       ActionKind        `json:"action"`
	DelayMs      int               `json:"delayMs,omitempty"`
	CustomStatus int               `json:"customStatus,omitempty"`
	CustomBody   string            `json:"customBody,omitempty"`
	StripHeaders []string          `json:"stripHeaders,omitempty"`
	DuplicateN   int               `json:"duplicateN,omitempty"`
	SetHeaders   map[string]string `json:"setHeaders,omitempty"`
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
	mu          sync.Mutex
	cfg         EngineConfig
	targets     map[string]*url.URL
	linkSim     *link.Simulator
	pending     map[string]*PendingFrame
	pendingList []*PendingFrame
	trace       []TraceEvent
	seq         atomic.Int64
	client      *http.Client
	traceFile   *os.File
	sseClients  map[chan string]struct{}
	autoRules   map[string]Decision // route+":"+phase -> auto override
}

func NewEngine(cfg EngineConfig) (*Engine, error) {
	if cfg.Mode == "" {
		cfg.Mode = "interactive"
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

func (e *Engine) SetMode(mode string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg.Mode = mode
	if mode == "auto" {
		// Release any currently paused frames with deliver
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
	routes := make([]string, 0, len(e.targets))
	for k := range e.targets {
		routes = append(routes, k)
	}
	return map[string]any{
		"mode":        e.cfg.Mode,
		"seed":        e.cfg.Seed,
		"linkProfile": e.cfg.LinkProfile,
		"badLink":     e.linkSim.InBad,
		"routes":      routes,
		"pending":     e.pendingList,
		"trace":       e.trace,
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

func (e *Engine) awaitDecision(route string, phase Phase, method, path string, status int, hdrs map[string]string, body []byte) (Decision, link.Sample) {
	e.mu.Lock()
	sample := e.linkSim.Step()
	mode := e.cfg.Mode
	autoRule, hasRule := e.autoRules[route+":"+string(phase)]
	e.mu.Unlock()

	if mode == "auto" {
		if hasRule {
			return autoRule, sample
		}
		if sample.Drop {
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
		_ = tc.SetLinger(0) // Kernel sends immediate TCP RST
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

func (e *Engine) HandleProxy(route string, targetPath string, w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	targetURL, ok := e.targets[route]
	profName := e.cfg.LinkProfile
	e.mu.Unlock()
	if !ok {
		http.Error(w, fmt.Sprintf("unknown wiretrap route %q", route), http.StatusBadGateway)
		return
	}

	reqBody, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	reqHdrs := flattenHeaders(r.Header)
	idemKey := r.Header.Get("Idempotency-Key")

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
		// Silent blackhole: hold until client context cancels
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

	upstreamCount := 1
	if reqDec.Action == ActionDuplicate && reqDec.DuplicateN > 1 {
		upstreamCount = reqDec.DuplicateN
	}

	var resp *http.Response
	var respBody []byte
	for i := 0; i < upstreamCount; i++ {
		u := *targetURL
		u.Path = targetPath
		u.RawQuery = r.URL.RawQuery

		upReq, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), bytes.NewReader(forwardBody))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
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

		var doErr error
		resp, doErr = e.client.Do(upReq)
		if doErr != nil {
			http.Error(w, fmt.Sprintf("upstream error: %v", doErr), http.StatusBadGateway)
			return
		}
		respBody, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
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

	if respDec.DelayMs > 0 {
		time.Sleep(time.Duration(respDec.DelayMs) * time.Millisecond)
	}
	switch respDec.Action {
	case ActionReset:
		// Real post-commit TCP RST: server committed, client gets ECONNRESET!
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
	for k, vals := range resp.Header {
		if http.CanonicalHeaderKey(k) == "Content-Length" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(outStatus)
	_, _ = w.Write(outBody)
}
