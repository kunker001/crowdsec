package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
)

const (
	defaultGeoPrimaryURL     = "https://ispip.clang.cn/all_cn.txt"
	defaultGeoFallbackURL    = "https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt"
	defaultGeoUpdateInterval = 168 // 7 days
	defaultGeoMinCIDRs       = 2000

	legacyGeoAllowlistFile = "/etc/geo-cn-only/allowlist.txt"
	legacyGeoCIDRFile      = "/var/lib/geo-cn-only/cn_ipv4.txt"
	legacyGeoServiceUnit   = "/etc/systemd/system/geo-cn-only.service"
)

var (
	ifaceNameRe  = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)
	nftCounterRe = regexp.MustCompile(`counter packets (\d+) bytes (\d+) drop`)
)

// GeoFWConfig is persisted in <stateDir>/config.json.
type GeoFWConfig struct {
	Enabled             bool     `json:"enabled"`
	WanInterface        string   `json:"wan_interface"`
	Allowlist           []string `json:"allowlist"`
	AutoUpdate          bool     `json:"auto_update"`
	UpdateIntervalHours int      `json:"update_interval_hours"`
	PrimaryURL          string   `json:"primary_url"`
	FallbackURL         string   `json:"fallback_url"`
	LastUpdatedAt       string   `json:"last_updated_at"`
	LastError           string   `json:"last_error"`
}

// GeoFWStats holds kernel nftables drop counters.
type GeoFWStats struct {
	InputDroppedPackets   uint64 `json:"input_dropped_packets"`
	InputDroppedBytes     uint64 `json:"input_dropped_bytes"`
	ForwardDroppedPackets uint64 `json:"forward_dropped_packets"`
	ForwardDroppedBytes   uint64 `json:"forward_dropped_bytes"`
}

// GeoFWRuntime represents the current kernel nftables state.
type GeoFWRuntime struct {
	Active bool
	Stats  GeoFWStats
}

// GeoFWSummary is embedded into /api/overview.
type GeoFWSummary struct {
	Supported             bool   `json:"supported"`
	Enabled               bool   `json:"enabled"`
	Active                bool   `json:"active"`
	CIDRCount             int    `json:"cidr_count"`
	AllowlistCount        int    `json:"allowlist_count"`
	InputDroppedPackets   uint64 `json:"input_dropped_packets"`
	ForwardDroppedPackets uint64 `json:"forward_dropped_packets"`
	LastUpdatedAt         string `json:"last_updated_at"`
}

// GeoFWStatus is returned by /api/geo-firewall/* endpoints.
type GeoFWStatus struct {
	Supported             bool       `json:"supported"`
	UnsupportedReason     string     `json:"unsupported_reason,omitempty"`
	Enabled               bool       `json:"enabled"`
	Active                bool       `json:"active"`
	WanInterface          string     `json:"wan_interface"`
	DetectedWanInterface  string     `json:"detected_wan_interface"`
	EffectiveWanInterface string     `json:"effective_wan_interface"`
	CIDRCount             int        `json:"cidr_count"`
	Allowlist             []string   `json:"allowlist"`
	AutoUpdate            bool       `json:"auto_update"`
	UpdateIntervalHours   int        `json:"update_interval_hours"`
	PrimaryURL            string     `json:"primary_url"`
	FallbackURL           string     `json:"fallback_url"`
	LastUpdatedAt         string     `json:"last_updated_at"`
	NextUpdateAt          string     `json:"next_update_at"`
	LastError             string     `json:"last_error"`
	Stats                 GeoFWStats `json:"stats"`
	ClientIP              string     `json:"client_ip"`
	LegacyServiceDetected bool       `json:"legacy_service_detected"`
	StateDir              string     `json:"state_dir"`
}

// GeoFWConfigUpdateReq updates persistent scheduler / interface settings.
type GeoFWConfigUpdateReq struct {
	WanInterface        *string `json:"wan_interface"`
	AutoUpdate          *bool   `json:"auto_update"`
	UpdateIntervalHours *int    `json:"update_interval_hours"`
	PrimaryURL          *string `json:"primary_url"`
	FallbackURL         *string `json:"fallback_url"`
}

type geoFirewallBackend interface {
	Supported() (bool, string)
	DetectWanInterface(ctx context.Context) (string, error)
	Apply(ctx context.Context, nftContent string) error
	Disable(ctx context.Context) error
	ReadRuntime(ctx context.Context) (GeoFWRuntime, error)
}

type linuxNFTBackend struct {
	stateDir string
}

func (b *linuxNFTBackend) Supported() (bool, string) {
	if runtime.GOOS != "linux" {
		return false, "内核级境外 IP 防护 (nftables) 仅支持 Linux 宿主机"
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return false, "未找到 nft 命令，请先安装 nftables"
	}
	return true, ""
}

func (b *linuxNFTBackend) DetectWanInterface(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, "ip", "-4", "route", "show", "default").Output()
	if err != nil {
		return "", fmt.Errorf("detecting default route: %w", err)
	}
	fields := strings.Fields(string(out))
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "dev" && isValidInterfaceName(fields[i+1]) {
			return fields[i+1], nil
		}
	}
	return "", errors.New("could not determine default WAN interface from ip route")
}

func (b *linuxNFTBackend) Apply(ctx context.Context, nftContent string) error {
	if err := os.MkdirAll(b.stateDir, 0o700); err != nil {
		return fmt.Errorf("creating geo-firewall state dir: %w", err)
	}
	tmpPath := filepath.Join(b.stateDir, "geo_cn_only.nft.tmp")
	finalPath := filepath.Join(b.stateDir, "geo_cn_only.nft")

	if err := os.WriteFile(tmpPath, []byte(nftContent), 0o600); err != nil {
		return fmt.Errorf("writing temp nft ruleset: %w", err)
	}
	if out, err := exec.CommandContext(ctx, "nft", "-c", "-f", tmpPath).CombinedOutput(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("nft syntax check failed: %s: %w", strings.TrimSpace(string(out)), err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("committing nft ruleset: %w", err)
	}
	if out, err := exec.CommandContext(ctx, "nft", "-f", finalPath).CombinedOutput(); err != nil {
		return fmt.Errorf("applying nft ruleset: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func (b *linuxNFTBackend) Disable(ctx context.Context) error {
	check := exec.CommandContext(ctx, "nft", "list", "table", "inet", "geo_cn_only")
	if err := check.Run(); err != nil {
		return nil
	}
	if out, err := exec.CommandContext(ctx, "nft", "delete", "table", "inet", "geo_cn_only").CombinedOutput(); err != nil {
		return fmt.Errorf("deleting geo_cn_only table: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func (b *linuxNFTBackend) ReadRuntime(ctx context.Context) (GeoFWRuntime, error) {
	out, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", "geo_cn_only").CombinedOutput()
	if err != nil {
		return GeoFWRuntime{Active: false}, nil
	}
	return GeoFWRuntime{
		Active: true,
		Stats:  parseNFTDropCounters(string(out)),
	}, nil
}

func resolveGeoStateDir(cfg *csconfig.Config) string {
	if envDir := strings.TrimSpace(os.Getenv("CROWDSEC_UI_GEO_DIR")); envDir != "" {
		return envDir
	}
	if cfg != nil && cfg.ConfigPaths != nil && cfg.ConfigPaths.DataDir != "" {
		return filepath.Join(cfg.ConfigPaths.DataDir, "geo-firewall")
	}
	return "/var/lib/crowdsec/data/geo-firewall"
}

// GeoFirewallManager manages table inet geo_cn_only rules, allowlists, and scheduled CIDR refreshes.
type GeoFirewallManager struct {
	stateDir   string
	backend    geoFirewallBackend
	httpClient *http.Client
	minCIDRs   int

	mu     sync.Mutex
	cfg    GeoFWConfig
	bgCtx  context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func defaultGeoFWConfig() GeoFWConfig {
	return GeoFWConfig{
		Enabled:             false,
		WanInterface:        "",
		Allowlist:           []string{},
		AutoUpdate:          true,
		UpdateIntervalHours: defaultGeoUpdateInterval,
		PrimaryURL:          defaultGeoPrimaryURL,
		FallbackURL:         defaultGeoFallbackURL,
	}
}

func NewGeoFirewallManager(stateDir string, backend geoFirewallBackend) *GeoFirewallManager {
	if backend == nil {
		backend = &linuxNFTBackend{stateDir: stateDir}
	}
	m := &GeoFirewallManager{
		stateDir: stateDir,
		backend:  backend,
		httpClient: &http.Client{
			Timeout: 45 * time.Second,
		},
		minCIDRs: defaultGeoMinCIDRs,
		cfg:      defaultGeoFWConfig(),
	}
	m.loadOrMigrate()
	return m
}

func (m *GeoFirewallManager) configPath() string {
	return filepath.Join(m.stateDir, "config.json")
}

func (m *GeoFirewallManager) cidrPath() string {
	return filepath.Join(m.stateDir, "cn_ipv4.txt")
}

func (m *GeoFirewallManager) loadOrMigrate() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		log.Warnf("geo-firewall: cannot create state dir %s: %v", m.stateDir, err)
	}

	raw, err := os.ReadFile(m.configPath())
	if err == nil {
		loaded := defaultGeoFWConfig()
		if jsonErr := json.Unmarshal(raw, &loaded); jsonErr == nil {
			m.normalizeConfigLocked(&loaded)
			m.cfg = loaded
			return
		}
		log.Warnf("geo-firewall: invalid %s, using defaults", m.configPath())
	}

	// First run: auto-migrate from standalone geo-cn-only installation when present on Linux.
	cfg := defaultGeoFWConfig()
	migrated := false
	if runtime.GOOS == "linux" {
		if allowBytes, rErr := os.ReadFile(legacyGeoAllowlistFile); rErr == nil {
			for _, line := range strings.Split(string(allowBytes), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if norm, nErr := normalizeIPv4OrCIDR(line); nErr == nil && !slices.Contains(cfg.Allowlist, norm) {
					cfg.Allowlist = append(cfg.Allowlist, norm)
				}
			}
			slices.Sort(cfg.Allowlist)
			migrated = true
		}

		if cidrBytes, rErr := os.ReadFile(legacyGeoCIDRFile); rErr == nil {
			if cidrs, pErr := parseCNIPv4List(strings.NewReader(string(cidrBytes)), m.minCIDRs); pErr == nil {
				if wErr := os.WriteFile(m.cidrPath(), []byte(strings.Join(cidrs, "\n")+"\n"), 0o600); wErr == nil {
					if info, stErr := os.Stat(legacyGeoCIDRFile); stErr == nil {
						cfg.LastUpdatedAt = info.ModTime().UTC().Format(time.RFC3339)
					}
					migrated = true
				}
			}
		}

		if ok, _ := m.backend.Supported(); ok {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			rt, rErr := m.backend.ReadRuntime(ctx)
			cancel()
			if rErr == nil && rt.Active {
				cfg.Enabled = true
				migrated = true
			}
		}
	}

	m.normalizeConfigLocked(&cfg)
	m.cfg = cfg
	if migrated {
		if err := m.saveConfigLocked(); err != nil {
			log.Warnf("geo-firewall: failed to persist migrated config: %v", err)
		} else {
			log.Infof("geo-firewall: migrated existing geo-cn-only state (%d allowlist entries, enabled=%v)", len(cfg.Allowlist), cfg.Enabled)
		}
	}
}

func (m *GeoFirewallManager) normalizeConfigLocked(cfg *GeoFWConfig) {
	if cfg.Allowlist == nil {
		cfg.Allowlist = []string{}
	}
	if cfg.UpdateIntervalHours < 1 {
		cfg.UpdateIntervalHours = defaultGeoUpdateInterval
	}
	if strings.TrimSpace(cfg.PrimaryURL) == "" {
		cfg.PrimaryURL = defaultGeoPrimaryURL
	}
	if strings.TrimSpace(cfg.FallbackURL) == "" {
		cfg.FallbackURL = defaultGeoFallbackURL
	}
}

func (m *GeoFirewallManager) saveConfigLocked() error {
	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m.cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.configPath() + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.configPath())
}

// Start applies persisted rules (if enabled) and starts the built-in background CIDR updater.
func (m *GeoFirewallManager) Start(parentCtx context.Context) {
	m.mu.Lock()
	if m.cancel != nil {
		m.mu.Unlock()
		return
	}
	m.bgCtx, m.cancel = context.WithCancel(parentCtx)
	ctx := m.bgCtx
	enabled := m.cfg.Enabled
	m.mu.Unlock()

	if enabled {
		if ok, _ := m.backend.Supported(); ok {
			applyCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			if _, err := m.applyCurrentLocked(applyCtx, false); err != nil {
				log.Warnf("geo-firewall: failed to apply rules on startup: %v", err)
			}
			cancel()
		}
	}

	m.wg.Add(1)
	go m.runScheduler(ctx)
}

func (m *GeoFirewallManager) Close() {
	m.mu.Lock()
	cancel := m.cancel
	m.cancel = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
		m.wg.Wait()
	}
}

func (m *GeoFirewallManager) runScheduler(ctx context.Context) {
	defer m.wg.Done()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.mu.Lock()
			due := m.cfg.Enabled && m.cfg.AutoUpdate && m.isUpdateDueLocked(time.Now().UTC())
			m.mu.Unlock()
			if !due {
				continue
			}
			if ok, _ := m.backend.Supported(); !ok {
				continue
			}
			runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			if _, _, err := m.UpdateCIDRs(runCtx, ""); err != nil {
				log.Warnf("geo-firewall: scheduled CIDR update failed: %v", err)
			} else {
				log.Info("geo-firewall: scheduled CN IPv4 CIDR update succeeded")
			}
			cancel()
		}
	}
}

func (m *GeoFirewallManager) isUpdateDueLocked(now time.Time) bool {
	if m.cfg.LastUpdatedAt == "" {
		return true
	}
	last, err := time.Parse(time.RFC3339, m.cfg.LastUpdatedAt)
	if err != nil {
		return true
	}
	interval := time.Duration(m.cfg.UpdateIntervalHours) * time.Hour
	return now.Sub(last) >= interval
}

func (m *GeoFirewallManager) readCachedCIDRs() ([]string, error) {
	raw, err := os.ReadFile(m.cidrPath())
	if err != nil {
		return nil, err
	}
	return parseCNIPv4List(strings.NewReader(string(raw)), m.minCIDRs)
}

func (m *GeoFirewallManager) countCachedCIDRs() int {
	cidrs, err := m.readCachedCIDRs()
	if err != nil {
		return 0
	}
	return len(cidrs)
}

func (m *GeoFirewallManager) downloadCIDRsLocked(ctx context.Context) ([]string, error) {
	urls := []string{m.cfg.PrimaryURL}
	if m.cfg.FallbackURL != "" && m.cfg.FallbackURL != m.cfg.PrimaryURL {
		urls = append(urls, m.cfg.FallbackURL)
	}

	var lastErr error
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := m.httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", u, err)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
			continue
		}
		cidrs, parseErr := parseCNIPv4List(resp.Body, m.minCIDRs)
		_ = resp.Body.Close()
		if parseErr != nil {
			lastErr = fmt.Errorf("%s: %w", u, parseErr)
			continue
		}

		if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
			return nil, err
		}
		tmp := m.cidrPath() + ".tmp"
		if err := os.WriteFile(tmp, []byte(strings.Join(cidrs, "\n")+"\n"), 0o600); err != nil {
			return nil, err
		}
		if err := os.Rename(tmp, m.cidrPath()); err != nil {
			return nil, err
		}
		m.cfg.LastUpdatedAt = time.Now().UTC().Format(time.RFC3339)
		m.cfg.LastError = ""
		_ = m.saveConfigLocked()
		return cidrs, nil
	}

	if lastErr == nil {
		lastErr = errors.New("no CIDR source URL configured")
	}
	m.cfg.LastError = lastErr.Error()
	_ = m.saveConfigLocked()
	return nil, lastErr
}

func (m *GeoFirewallManager) resolveWanLocked(ctx context.Context) (string, error) {
	if m.cfg.WanInterface != "" {
		if !isValidInterfaceName(m.cfg.WanInterface) {
			return "", fmt.Errorf("invalid WAN interface name: %q", m.cfg.WanInterface)
		}
		return m.cfg.WanInterface, nil
	}
	return m.backend.DetectWanInterface(ctx)
}

func (m *GeoFirewallManager) applyCurrentLocked(ctx context.Context, forceDownload bool) (int, error) {
	if ok, reason := m.backend.Supported(); !ok {
		return 0, errors.New(reason)
	}

	var cidrs []string
	var err error
	if !forceDownload {
		cidrs, err = m.readCachedCIDRs()
	}
	if forceDownload || err != nil {
		cidrs, err = m.downloadCIDRsLocked(ctx)
		if err != nil {
			return 0, err
		}
	}

	wanIf, err := m.resolveWanLocked(ctx)
	if err != nil {
		m.cfg.LastError = err.Error()
		_ = m.saveConfigLocked()
		return 0, err
	}

	nftRules := renderGeoNFTRuleset(wanIf, m.cfg.Allowlist, cidrs)
	if err := m.backend.Apply(ctx, nftRules); err != nil {
		m.cfg.LastError = err.Error()
		_ = m.saveConfigLocked()
		return 0, err
	}

	m.cfg.LastError = ""
	_ = m.saveConfigLocked()
	return len(cidrs), nil
}

func (m *GeoFirewallManager) Summary(ctx context.Context) GeoFWSummary {
	supported, _ := m.backend.Supported()
	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()

	summary := GeoFWSummary{
		Supported:      supported,
		Enabled:        cfg.Enabled,
		CIDRCount:      m.countCachedCIDRs(),
		AllowlistCount: len(cfg.Allowlist),
		LastUpdatedAt:  cfg.LastUpdatedAt,
	}
	if supported {
		if rt, err := m.backend.ReadRuntime(ctx); err == nil {
			summary.Active = rt.Active
			summary.InputDroppedPackets = rt.Stats.InputDroppedPackets
			summary.ForwardDroppedPackets = rt.Stats.ForwardDroppedPackets
		}
	}
	return summary
}

func (m *GeoFirewallManager) Status(ctx context.Context, clientIP string) GeoFWStatus {
	supported, reason := m.backend.Supported()
	m.mu.Lock()
	cfg := m.cfg
	allowCopy := slices.Clone(cfg.Allowlist)
	m.mu.Unlock()

	detectedWan := ""
	if supported {
		if w, err := m.backend.DetectWanInterface(ctx); err == nil {
			detectedWan = w
		}
	}
	effectiveWan := cfg.WanInterface
	if effectiveWan == "" {
		effectiveWan = detectedWan
	}

	var rt GeoFWRuntime
	if supported {
		if got, err := m.backend.ReadRuntime(ctx); err == nil {
			rt = got
		}
	}

	nextUpdate := ""
	if cfg.Enabled && cfg.AutoUpdate {
		if last, err := time.Parse(time.RFC3339, cfg.LastUpdatedAt); err == nil {
			nextUpdate = last.Add(time.Duration(cfg.UpdateIntervalHours) * time.Hour).UTC().Format(time.RFC3339)
		}
	}

	_, legacyErr := os.Stat(legacyGeoServiceUnit)
	normClient := ""
	if addr, err := netip.ParseAddr(strings.TrimSpace(clientIP)); err == nil && addr.Is4() && !addr.IsLoopback() {
		normClient = addr.String()
	}

	return GeoFWStatus{
		Supported:             supported,
		UnsupportedReason:     reason,
		Enabled:               cfg.Enabled,
		Active:                rt.Active,
		WanInterface:          cfg.WanInterface,
		DetectedWanInterface:  detectedWan,
		EffectiveWanInterface: effectiveWan,
		CIDRCount:             m.countCachedCIDRs(),
		Allowlist:             allowCopy,
		AutoUpdate:            cfg.AutoUpdate,
		UpdateIntervalHours:   cfg.UpdateIntervalHours,
		PrimaryURL:            cfg.PrimaryURL,
		FallbackURL:           cfg.FallbackURL,
		LastUpdatedAt:         cfg.LastUpdatedAt,
		NextUpdateAt:          nextUpdate,
		LastError:             cfg.LastError,
		Stats:                 rt.Stats,
		ClientIP:              normClient,
		LegacyServiceDetected: legacyErr == nil,
		StateDir:              m.stateDir,
	}
}

func (m *GeoFirewallManager) Enable(ctx context.Context, wanIf, clientIP string, autoAddClientIP bool) (GeoFWStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if wanIf = strings.TrimSpace(wanIf); wanIf != "" {
		if !isValidInterfaceName(wanIf) {
			return GeoFWStatus{}, fmt.Errorf("无效网卡名称: %q", wanIf)
		}
		m.cfg.WanInterface = wanIf
	}

	if autoAddClientIP {
		if addr, err := netip.ParseAddr(strings.TrimSpace(clientIP)); err == nil && addr.Is4() && !addr.IsLoopback() {
			cidr := addr.String() + "/32"
			if !slices.Contains(m.cfg.Allowlist, cidr) {
				m.cfg.Allowlist = append(m.cfg.Allowlist, cidr)
				slices.Sort(m.cfg.Allowlist)
			}
		}
	}

	if _, err := m.applyCurrentLocked(ctx, false); err != nil {
		return GeoFWStatus{}, err
	}

	m.cfg.Enabled = true
	if err := m.saveConfigLocked(); err != nil {
		return GeoFWStatus{}, err
	}
	return m.statusUnlocked(ctx, clientIP), nil
}

func (m *GeoFirewallManager) Disable(ctx context.Context, clientIP string) (GeoFWStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if ok, _ := m.backend.Supported(); ok {
		if err := m.backend.Disable(ctx); err != nil {
			m.cfg.LastError = err.Error()
			_ = m.saveConfigLocked()
			return GeoFWStatus{}, err
		}
	}
	m.cfg.Enabled = false
	m.cfg.LastError = ""
	if err := m.saveConfigLocked(); err != nil {
		return GeoFWStatus{}, err
	}
	return m.statusUnlocked(ctx, clientIP), nil
}

func (m *GeoFirewallManager) UpdateCIDRs(ctx context.Context, clientIP string) (GeoFWStatus, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cidrs, err := m.downloadCIDRsLocked(ctx)
	if err != nil {
		return GeoFWStatus{}, 0, err
	}

	if m.cfg.Enabled {
		if ok, _ := m.backend.Supported(); ok {
			wanIf, wErr := m.resolveWanLocked(ctx)
			if wErr != nil {
				m.cfg.LastError = wErr.Error()
				_ = m.saveConfigLocked()
				return GeoFWStatus{}, 0, wErr
			}
			nftRules := renderGeoNFTRuleset(wanIf, m.cfg.Allowlist, cidrs)
			if aErr := m.backend.Apply(ctx, nftRules); aErr != nil {
				m.cfg.LastError = aErr.Error()
				_ = m.saveConfigLocked()
				return GeoFWStatus{}, 0, aErr
			}
		}
	}

	return m.statusUnlocked(ctx, clientIP), len(cidrs), nil
}

func (m *GeoFirewallManager) UpdateConfig(ctx context.Context, req GeoFWConfigUpdateReq, clientIP string) (GeoFWStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	wanChanged := false
	if req.WanInterface != nil {
		trimmed := strings.TrimSpace(*req.WanInterface)
		if !isValidInterfaceName(trimmed) {
			return GeoFWStatus{}, fmt.Errorf("无效网卡名称: %q", trimmed)
		}
		if trimmed != m.cfg.WanInterface {
			m.cfg.WanInterface = trimmed
			wanChanged = true
		}
	}
	if req.AutoUpdate != nil {
		m.cfg.AutoUpdate = *req.AutoUpdate
	}
	if req.UpdateIntervalHours != nil {
		if *req.UpdateIntervalHours < 1 || *req.UpdateIntervalHours > 8760 {
			return GeoFWStatus{}, errors.New("更新间隔必须在 1 到 8760 小时之间")
		}
		m.cfg.UpdateIntervalHours = *req.UpdateIntervalHours
	}
	if req.PrimaryURL != nil && strings.TrimSpace(*req.PrimaryURL) != "" {
		m.cfg.PrimaryURL = strings.TrimSpace(*req.PrimaryURL)
	}
	if req.FallbackURL != nil {
		m.cfg.FallbackURL = strings.TrimSpace(*req.FallbackURL)
	}

	if err := m.saveConfigLocked(); err != nil {
		return GeoFWStatus{}, err
	}

	if wanChanged && m.cfg.Enabled {
		if ok, _ := m.backend.Supported(); ok {
			if _, err := m.applyCurrentLocked(ctx, false); err != nil {
				return GeoFWStatus{}, err
			}
		}
	}
	return m.statusUnlocked(ctx, clientIP), nil
}

func (m *GeoFirewallManager) AddAllowlist(ctx context.Context, rawValues []string, clientIP string) (GeoFWStatus, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	added := 0
	for _, raw := range rawValues {
		norm, err := normalizeIPv4OrCIDR(raw)
		if err != nil {
			return GeoFWStatus{}, 0, err
		}
		if !slices.Contains(m.cfg.Allowlist, norm) {
			m.cfg.Allowlist = append(m.cfg.Allowlist, norm)
			added++
		}
	}
	slices.Sort(m.cfg.Allowlist)

	if err := m.saveConfigLocked(); err != nil {
		return GeoFWStatus{}, 0, err
	}
	if added > 0 && m.cfg.Enabled {
		if ok, _ := m.backend.Supported(); ok {
			if _, err := m.applyCurrentLocked(ctx, false); err != nil {
				return GeoFWStatus{}, 0, err
			}
		}
	}
	return m.statusUnlocked(ctx, clientIP), added, nil
}

func (m *GeoFirewallManager) RemoveAllowlist(ctx context.Context, rawValues []string, clientIP string) (GeoFWStatus, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	toRemove := make(map[string]struct{}, len(rawValues))
	for _, raw := range rawValues {
		norm, err := normalizeIPv4OrCIDR(raw)
		if err != nil {
			return GeoFWStatus{}, 0, err
		}
		toRemove[norm] = struct{}{}
	}

	removed := 0
	next := make([]string, 0, len(m.cfg.Allowlist))
	for _, existing := range m.cfg.Allowlist {
		if _, drop := toRemove[existing]; drop {
			removed++
			continue
		}
		next = append(next, existing)
	}
	m.cfg.Allowlist = next

	if err := m.saveConfigLocked(); err != nil {
		return GeoFWStatus{}, 0, err
	}
	if removed > 0 && m.cfg.Enabled {
		if ok, _ := m.backend.Supported(); ok {
			if _, err := m.applyCurrentLocked(ctx, false); err != nil {
				return GeoFWStatus{}, 0, err
			}
		}
	}
	return m.statusUnlocked(ctx, clientIP), removed, nil
}

func (m *GeoFirewallManager) statusUnlocked(ctx context.Context, clientIP string) GeoFWStatus {
	m.mu.Unlock()
	defer m.mu.Lock()
	return m.Status(ctx, clientIP)
}

func isValidInterfaceName(name string) bool {
	if name == "" {
		return true
	}
	return ifaceNameRe.MatchString(name)
}

func normalizeIPv4OrCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("IP 或 CIDR 不能为空")
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil || !pfx.Addr().Is4() {
			return "", fmt.Errorf("无效的 IPv4 CIDR: %q", s)
		}
		return pfx.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is4() {
		return "", fmt.Errorf("无效的 IPv4 地址: %q", s)
	}
	return addr.String() + "/32", nil
}

func parseCNIPv4List(r io.Reader, minCount int) ([]string, error) {
	seen := make(map[string]struct{}, 4500)
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pfx, err := netip.ParsePrefix(line)
		if err != nil || !pfx.Addr().Is4() {
			continue
		}
		seen[pfx.Masked().String()] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	cidrs := make([]string, 0, len(seen))
	for c := range seen {
		cidrs = append(cidrs, c)
	}
	slices.Sort(cidrs)

	if minCount > 0 && len(cidrs) < minCount {
		return nil, fmt.Errorf("仅解析到 %d 条有效 IPv4 CIDR（低于安全阈值 %d），拒绝更新", len(cidrs), minCount)
	}
	return cidrs, nil
}

func renderGeoNFTRuleset(wanIf string, allowlist []string, cnCIDRs []string) string {
	var b strings.Builder
	b.WriteString("table inet geo_cn_only\n")
	b.WriteString("delete table inet geo_cn_only\n\n")
	b.WriteString("table inet geo_cn_only {\n")
	b.WriteString("    set private_v4 {\n")
	b.WriteString("        type ipv4_addr\n")
	b.WriteString("        flags interval\n")
	b.WriteString("        auto-merge\n")
	b.WriteString("        elements = { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 }\n")
	b.WriteString("    }\n\n")

	b.WriteString("    set custom_allow_v4 {\n")
	b.WriteString("        type ipv4_addr\n")
	b.WriteString("        flags interval\n")
	b.WriteString("        auto-merge\n")
	if len(allowlist) > 0 {
		b.WriteString("        elements = { ")
		b.WriteString(strings.Join(allowlist, ", "))
		b.WriteString(" }\n")
	}
	b.WriteString("    }\n\n")

	b.WriteString("    set cn_v4 {\n")
	b.WriteString("        type ipv4_addr\n")
	b.WriteString("        flags interval\n")
	b.WriteString("        auto-merge\n")
	b.WriteString("        elements = { ")
	b.WriteString(strings.Join(cnCIDRs, ", "))
	b.WriteString(" }\n")
	b.WriteString("    }\n\n")

	for _, chain := range []string{"input", "forward"} {
		fmt.Fprintf(&b, "    chain %s {\n", chain)
		fmt.Fprintf(&b, "        type filter hook %s priority -20; policy accept;\n", chain)
		fmt.Fprintf(&b, "        iifname != \"%s\" accept\n", wanIf)
		b.WriteString("        ct state established,related accept\n")
		b.WriteString("        ip saddr @private_v4 accept\n")
		b.WriteString("        ip saddr @custom_allow_v4 accept\n")
		b.WriteString("        ip saddr @cn_v4 accept\n")
		b.WriteString("        meta nfproto ipv4 counter drop\n")
		b.WriteString("    }\n\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func parseNFTDropCounters(text string) GeoFWStats {
	var stats GeoFWStats
	currentChain := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "chain input") {
			currentChain = "input"
			continue
		}
		if strings.HasPrefix(line, "chain forward") {
			currentChain = "forward"
			continue
		}
		if line == "}" && currentChain != "" {
			currentChain = ""
			continue
		}
		if currentChain == "" {
			continue
		}
		matches := nftCounterRe.FindStringSubmatch(line)
		if len(matches) != 3 {
			continue
		}
		pkts, pErr := strconv.ParseUint(matches[1], 10, 64)
		byt, bErr := strconv.ParseUint(matches[2], 10, 64)
		if pErr != nil || bErr != nil {
			continue
		}
		switch currentChain {
		case "input":
			stats.InputDroppedPackets += pkts
			stats.InputDroppedBytes += byt
		case "forward":
			stats.ForwardDroppedPackets += pkts
			stats.ForwardDroppedBytes += byt
		}
	}
	return stats
}
