package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

type mockGeoBackend struct {
	mu         sync.Mutex
	supported  bool
	reason     string
	wanIf      string
	active     bool
	lastRules  string
	applyCount int
	stats      GeoFWStats
}

func (m *mockGeoBackend) Supported() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.supported, m.reason
}

func (m *mockGeoBackend) DetectWanInterface(context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.wanIf, nil
}

func (m *mockGeoBackend) Apply(_ context.Context, nftContent string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastRules = nftContent
	m.applyCount++
	m.active = true
	return nil
}

func (m *mockGeoBackend) Disable(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active = false
	return nil
}

func (m *mockGeoBackend) ReadRuntime(context.Context) (GeoFWRuntime, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return GeoFWRuntime{Active: m.active, Stats: m.stats}, nil
}

func generateSyntheticCIDRs(count int) string {
	var b strings.Builder
	for i := 0; i < count; i++ {
		a := 1 + (i/256)%100
		c := i % 256
		fmt.Fprintf(&b, "%d.0.%d.0/24\n", a, c)
	}
	return b.String()
}

func TestNormalizeIPv4OrCIDR(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "bare ipv4 gets /32", input: "203.0.113.10", want: "203.0.113.10/32"},
		{name: "cidr masked cleanly", input: "203.0.113.42/24", want: "203.0.113.0/24"},
		{name: "ipv6 rejected", input: "2001:db8::1", wantErr: true},
		{name: "garbage rejected", input: "not-an-ip", wantErr: true},
		{name: "empty rejected", input: "   ", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeIPv4OrCIDR(tc.input)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestRenderGeoNFTRuleset(t *testing.T) {
	t.Run("empty allowlist omits elements line", func(t *testing.T) {
		rules := renderGeoNFTRuleset("eth0", nil, []string{"1.0.1.0/24", "1.0.2.0/23"})
		require.Contains(t, rules, "table inet geo_cn_only\ndelete table inet geo_cn_only")
		require.Contains(t, rules, `iifname != "eth0" accept`)
		require.Contains(t, rules, "type filter hook input priority -20; policy accept;")
		require.Contains(t, rules, "type filter hook forward priority -20; policy accept;")
		require.Contains(t, rules, "set custom_allow_v4 {\n        type ipv4_addr\n        flags interval\n        auto-merge\n    }")
		require.Contains(t, rules, "elements = { 1.0.1.0/24, 1.0.2.0/23 }")
	})

	t.Run("populated allowlist renders elements", func(t *testing.T) {
		rules := renderGeoNFTRuleset("ens3", []string{"203.0.113.5/32"}, []string{"1.0.1.0/24"})
		require.Contains(t, rules, `iifname != "ens3" accept`)
		require.Contains(t, rules, "elements = { 203.0.113.5/32 }")
	})
}

func TestParseNFTDropCounters(t *testing.T) {
	sample := `
table inet geo_cn_only {
	chain input {
		type filter hook input priority -20; policy accept;
		iifname != "eth0" accept
		meta nfproto ipv4 counter packets 110 bytes 26648 drop
	}
	chain forward {
		type filter hook forward priority -20; policy accept;
		meta nfproto ipv4 counter packets 8 bytes 6020 drop
	}
}
`
	stats := parseNFTDropCounters(sample)
	require.Equal(t, uint64(110), stats.InputDroppedPackets)
	require.Equal(t, uint64(26648), stats.InputDroppedBytes)
	require.Equal(t, uint64(8), stats.ForwardDroppedPackets)
	require.Equal(t, uint64(6020), stats.ForwardDroppedBytes)
}

func TestGeoFirewallHTTPWorkflow(t *testing.T) {
	validBody := generateSyntheticCIDRs(2100)
	serveCorrupt := false

	cidrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if serveCorrupt {
			_, _ = w.Write([]byte("1.0.1.0/24\n1.0.2.0/23\n"))
			return
		}
		_, _ = w.Write([]byte(validBody))
	}))
	defer cidrSrv.Close()

	srv, devDir := setupTestServer(t, "")
	srv.geoFW.Close()

	mock := &mockGeoBackend{
		supported: true,
		wanIf:     "eth0",
		stats: GeoFWStats{
			InputDroppedPackets:   42,
			InputDroppedBytes:     2048,
			ForwardDroppedPackets: 3,
			ForwardDroppedBytes:   256,
		},
	}
	stateDir := devDir + "/geo-test"
	mgr := NewGeoFirewallManager(stateDir, mock)
	mgr.minCIDRs = 2000
	mgr.cfg.PrimaryURL = cidrSrv.URL
	mgr.cfg.FallbackURL = ""
	srv.geoFW = mgr

	t.Run("enable downloads cidrs, auto-adds client ip, and applies rules", func(t *testing.T) {
		rec := doJSONRequest(t, srv, http.MethodPost, "/api/geo-firewall/enable", map[string]any{
			"auto_add_client_ip": true,
		}, "")
		require.Equal(t, http.StatusOK, rec.Code)

		var st GeoFWStatus
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st))
		require.True(t, st.Enabled)
		require.True(t, st.Active)
		require.Equal(t, 2100, st.CIDRCount)
		require.Equal(t, "eth0", st.EffectiveWanInterface)
		require.Contains(t, st.Allowlist, "192.0.2.1/32")
		require.Equal(t, 1, mock.applyCount)
		require.Contains(t, mock.lastRules, "192.0.2.1/32")
	})

	t.Run("allowlist add and remove re-applies rules", func(t *testing.T) {
		addRec := doJSONRequest(t, srv, http.MethodPost, "/api/geo-firewall/allowlist", map[string]any{
			"values": []string{"203.0.113.9"},
		}, "")
		require.Equal(t, http.StatusOK, addRec.Code)
		require.Contains(t, mock.lastRules, "203.0.113.9/32")

		rmRec := doJSONRequest(t, srv, http.MethodDelete, "/api/geo-firewall/allowlist", map[string]any{
			"values": []string{"203.0.113.9"},
		}, "")
		require.Equal(t, http.StatusOK, rmRec.Code)
		require.NotContains(t, mock.lastRules, "203.0.113.9/32")
	})

	t.Run("corrupt CIDR source below threshold is rejected without clobbering cache", func(t *testing.T) {
		serveCorrupt = true
		rec := doJSONRequest(t, srv, http.MethodPost, "/api/geo-firewall/update", nil, "")
		require.Equal(t, http.StatusBadGateway, rec.Code)

		statusRec := doJSONRequest(t, srv, http.MethodGet, "/api/geo-firewall/status", nil, "")
		require.Equal(t, http.StatusOK, statusRec.Code)
		var st GeoFWStatus
		require.NoError(t, json.Unmarshal(statusRec.Body.Bytes(), &st))
		require.Equal(t, 2100, st.CIDRCount)
		serveCorrupt = false
	})

	t.Run("config updates persist across manager reload", func(t *testing.T) {
		interval := 72
		auto := false
		rec := doJSONRequest(t, srv, http.MethodPut, "/api/geo-firewall/config", map[string]any{
			"auto_update":           auto,
			"update_interval_hours": interval,
			"wan_interface":         "ens3",
		}, "")
		require.Equal(t, http.StatusOK, rec.Code)
		require.Contains(t, mock.lastRules, `iifname != "ens3" accept`)

		reloaded := NewGeoFirewallManager(stateDir, mock)
		defer reloaded.Close()
		st := reloaded.Status(context.Background(), "")
		require.True(t, st.Enabled)
		require.False(t, st.AutoUpdate)
		require.Equal(t, 72, st.UpdateIntervalHours)
		require.Equal(t, "ens3", st.WanInterface)
		require.Equal(t, 2100, st.CIDRCount)
	})

	t.Run("disable removes table and overview reflects status", func(t *testing.T) {
		rec := doJSONRequest(t, srv, http.MethodPost, "/api/geo-firewall/disable", nil, "")
		require.Equal(t, http.StatusOK, rec.Code)
		var st GeoFWStatus
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st))
		require.False(t, st.Enabled)
		require.False(t, st.Active)

		ovRec := doJSONRequest(t, srv, http.MethodGet, "/api/overview", nil, "")
		require.Equal(t, http.StatusOK, ovRec.Code)
		var ov map[string]any
		require.NoError(t, json.Unmarshal(ovRec.Body.Bytes(), &ov))
		geo := ov["geo_firewall"].(map[string]any)
		require.Equal(t, false, geo["enabled"])
		require.Equal(t, float64(2100), geo["cidr_count"])
	})
}
