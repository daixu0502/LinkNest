package app

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type diagnosticCache struct {
	mu       sync.Mutex
	running  bool
	checked  time.Time
	values   map[string]any
	backends sync.Map
	checking map[string]struct{}
}

func (d *diagnosticCache) snapshot() map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.values == nil {
		return map[string]any{"state": "unchecked", "message": "运行环境尚未检查", "refreshing": d.running}
	}
	out := map[string]any{}
	for k, v := range d.values {
		out[k] = v
	}
	out["refreshing"] = d.running
	return out
}
func (d *diagnosticCache) refresh(f *Firewall) {
	d.mu.Lock()
	if d.running || time.Since(d.checked) < 30*time.Second {
		d.mu.Unlock()
		return
	}
	d.running = true
	d.mu.Unlock()
	go func() {
		values := map[string]any{"state": "checked", "os": runtime.GOOS, "architecture": runtime.GOARCH, "networkMode": "未确认（请核对 Docker 网络模式）", "firewallAuthorized": f.enabled}
		if mode := os.Getenv("LINKNEST_NETWORK_MODE"); mode != "" {
			values["networkMode"] = mode + "（部署声明）"
		}
		capAdmin, capRaw := false, false
		if b, e := os.ReadFile("/proc/self/status"); e == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(line, "CapEff:") {
					v, _ := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
					capAdmin = v&(1<<12) != 0
					capRaw = v&(1<<13) != 0
				}
			}
		}
		values["netAdmin"] = capAdmin
		values["netRaw"] = capRaw
		values["xtablesLock"] = "不可读写或不存在"
		if file, e := os.OpenFile("/run/xtables.lock", os.O_RDWR, 0); e == nil {
			file.Close()
			values["xtablesLock"] = "可读写（共享挂载需核对部署参数）"
		}
		families := map[string]any{}
		for _, v6 := range []bool{false, true} {
			family, path := "ipv4", "/proc/sys/net/ipv4/ip_forward"
			if v6 {
				family = "ipv6"
				path = "/proc/sys/net/ipv6/conf/all/forwarding"
			}
			bin, _, _ := kernelTools(v6)
			entry := map[string]any{"filter": "未确认", "nat": "未确认", "forwarding": "未确认", "backend": "未确认"}
			if b, e := os.ReadFile(path); e == nil {
				entry["forwarding"] = strings.TrimSpace(string(b)) == "1"
			}
			if runtime.GOOS == "linux" {
				if output, e := command(bin, []string{"--version"}, ""); e == nil {
					entry["backend"] = strings.TrimSpace(output)
				} else {
					entry["backend"] = e.Error()
				}
				if capAdmin && capRaw {
					for _, table := range []string{"filter", "nat"} {
						if _, e := command(bin, []string{"-w", "1", "-t", table, "-S"}, ""); e == nil {
							entry[table] = "可读取"
						} else {
							entry[table] = e.Error()
						}
					}
				}
			}
			families[family] = entry
		}
		values["families"] = families
		values["checked"] = time.Now().Format(time.RFC3339)
		d.mu.Lock()
		d.values = values
		d.checked = time.Now()
		d.running = false
		d.mu.Unlock()
	}()
}

type backendResult struct {
	revision string
	part     StatusPart
	routes   map[string]StatusPart
}

func (a *App) ruleStatuses(revision string) []RuleStatus {
	list := a.engine.statuses()
	for i := range list {
		if value, ok := a.diagnostics.backends.Load(list[i].ID); ok {
			result := value.(backendResult)
			if result.revision == revision {
				list[i].Backend = result.part
				list[i].RouteBackends = result.routes
			}
		}
	}
	return list
}
func (a *App) checkBackend(w http.ResponseWriter, r *http.Request) {
	var q struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &q) {
		return
	}
	d := &a.diagnostics
	d.mu.Lock()
	_, alreadyChecking := d.checking[q.ID]
	if alreadyChecking || len(d.checking) >= 2 {
		d.mu.Unlock()
		fail(w, 429, "已有检查正在运行")
		return
	}
	if d.checking == nil {
		d.checking = make(map[string]struct{})
	}
	d.checking[q.ID] = struct{}{}
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.checking, q.ID)
		d.mu.Unlock()
	}()
	cfg, revision := a.store.snapshotRevision()
	var rule *Rule
	for _, v := range cfg.Rules {
		if v.ID == q.ID {
			copy := v
			rule = &copy
			break
		}
	}
	if rule == nil {
		fail(w, 404, "规则不存在")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	result := backendResult{revision: revision}
	switch rule.Kind {
	case "web":
		result.part, result.routes = checkRouteBackends(ctx, rule.Routes)
	case "udp":
		result.part = checkedBackendStatus("unchecked", "UDP 无通用握手，需使用实际业务验证")
	default:
		result.part = probeBackend(ctx, rule.Target, nil)
	}
	if r.Context().Err() != nil {
		return
	}
	d.backends.Store(q.ID, result)
	respond(w, 200, map[string]any{"ok": true, "backend": result.part, "routeBackends": result.routes})
}

func checkRouteBackends(ctx context.Context, routes []WebRoute) (StatusPart, map[string]StatusPart) {
	results := make([]StatusPart, len(routes))
	var checks sync.WaitGroup
	// Give all 128 supported routes a probe within the overall check timeout.
	slots := make(chan struct{}, 32)
	for i, route := range routes {
		if !route.Enabled || route.Backend == "bookmarks" || route.Backend == "wol" {
			continue
		}
		slots <- struct{}{}
		checks.Go(func() {
			defer func() { <-slots }()
			u, err := proxyTargetURL(route.Target)
			if err != nil {
				results[i] = checkedBackendStatus("error", err.Error())
				return
			}
			var config *tls.Config
			if u.Scheme == "https" {
				config = &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, InsecureSkipVerify: route.SkipTLSVerify}
			}
			results[i] = probeBackend(ctx, originAddress(u), config)
		})
	}
	checks.Wait()

	byRoute := make(map[string]StatusPart)
	var summary StatusPart
	for i, result := range results {
		if result.State == "" {
			continue
		}
		byRoute[routes[i].ID] = result
		if summary.State == "" || (summary.State != "error" && result.State == "error") {
			summary = result
		}
	}
	if len(byRoute) == 0 {
		summary = checkedBackendStatus("unchecked", "没有需要检查的外部后端")
	}
	return summary, byRoute
}

func probeBackend(ctx context.Context, address string, config *tls.Config) StatusPart {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return checkedBackendStatus("error", fmt.Sprintf("%s 连接失败：%v", address, err))
	}
	defer conn.Close()
	if config != nil {
		if err := tls.Client(conn, config).HandshakeContext(ctx); err != nil {
			return checkedBackendStatus("error", fmt.Sprintf("%s TLS 握手失败：%v", address, err))
		}
	}
	return checkedBackendStatus("reachable", "TCP 连接可达；不代表应用或公网访问正常")
}

func checkedBackendStatus(state, message string) StatusPart {
	return StatusPart{State: state, Message: message + " · " + time.Now().Format(time.RFC3339)}
}
