package nemesis

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

type ContainerInfo struct {
	ID     string   `json:"Id"`
	Names  []string `json:"Names"`
	Image  string   `json:"Image"`
	State  string   `json:"State"`
	Status string   `json:"Status"`
}

type Controller struct {
	mu       sync.Mutex
	client   *http.Client
	skewDir  string
	skewMap  map[string]int64
	lastErr  string
	frozenID map[string]bool
}

func NewController(skewDir string) *Controller {
	if skewDir == "" {
		skewDir = filepath.Join(".", "skew")
	}
	_ = os.MkdirAll(skewDir, 0755)

	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if runtime.GOOS == "windows" {
				return net.DialTimeout("tcp", "127.0.0.1:2375", 2*time.Second)
			}
			return net.DialTimeout("unix", "/var/run/docker.sock", 2*time.Second)
		},
	}
	return &Controller{
		client:   &http.Client{Transport: tr, Timeout: 5 * time.Second},
		skewDir:  skewDir,
		skewMap:  make(map[string]int64),
		frozenID: make(map[string]bool),
	}
}

func (c *Controller) ListContainers() ([]ContainerInfo, string) {
	resp, err := c.client.Get("http://docker/containers/json?all=1")
	if err != nil {
		c.mu.Lock()
		c.lastErr = err.Error()
		c.mu.Unlock()
		return nil, err.Error()
	}
	defer resp.Body.Close()
	var list []ContainerInfo
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return nil, err.Error()
	}
	c.mu.Lock()
	c.lastErr = ""
	c.mu.Unlock()
	return list, ""
}

func (c *Controller) Signal(containerID, sig string) error {
	url := fmt.Sprintf("http://docker/containers/%s/kill?signal=%s", containerID, sig)
	req, err := http.NewRequest(http.MethodPost, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("docker signal %s returned HTTP %d", sig, resp.StatusCode)
	}
	return nil
}

func (c *Controller) Freeze(containerID string, duration time.Duration) error {
	if err := c.Signal(containerID, "SIGSTOP"); err != nil {
		return err
	}
	c.mu.Lock()
	c.frozenID[containerID] = true
	c.mu.Unlock()

	go func() {
		time.Sleep(duration)
		_ = c.Signal(containerID, "SIGCONT")
		c.mu.Lock()
		delete(c.frozenID, containerID)
		c.mu.Unlock()
	}()
	return nil
}

func (c *Controller) SetClockSkew(targetName string, skewMs int64) error {
	c.mu.Lock()
	c.skewMap[targetName] = skewMs
	c.mu.Unlock()
	p := filepath.Join(c.skewDir, targetName+".ms")
	return os.WriteFile(p, []byte(fmt.Sprintf("%d\n", skewMs)), 0644)
}

func (c *Controller) Status() map[string]any {
	containers, errStr := c.ListContainers()
	c.mu.Lock()
	defer c.mu.Unlock()
	return map[string]any{
		"containers": containers,
		"dockerErr":  errStr,
		"clockSkew":  c.skewMap,
		"frozen":     c.frozenID,
		"skewDir":    c.skewDir,
	}
}
