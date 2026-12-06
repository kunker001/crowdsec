package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func setupTestServer(t *testing.T, token string) (*Server, string) {
	t.Helper()
	devDir := t.TempDir()

	cfg, err := LoadUIConfig("", devDir)
	require.NoError(t, err)

	acquisFile := filepath.Join(devDir, "config", "acquis.yaml")
	err = os.WriteFile(acquisFile, []byte("filenames:\n  - /var/log/auth.log\nlabels:\n  type: syslog\n"), 0o600)
	require.NoError(t, err)
	_ = cfg.LoadCrowdsec()

	srv, err := NewServer(context.Background(), cfg, token)
	require.NoError(t, err)
	t.Cleanup(func() {
		srv.Close()
	})

	return srv, devDir
}

func doJSONRequest(t *testing.T, srv *Server, method, path string, body any, token string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		err := json.NewEncoder(&buf).Encode(body)
		require.NoError(t, err)
	}

	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)
	return rec
}

func TestAuthMiddleware(t *testing.T) {
	srv, _ := setupTestServer(t, "secret-admin-token")

	cases := []struct {
		name       string
		path       string
		token      string
		wantStatus int
	}{
		{
			name:       "unauthenticated request rejected",
			path:       "/api/overview",
			token:      "",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "wrong token rejected",
			path:       "/api/overview",
			token:      "wrong-token",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "valid bearer token accepted",
			path:       "/api/overview",
			token:      "secret-admin-token",
			wantStatus: http.StatusOK,
		},
		{
			name:       "auth check endpoint remains public",
			path:       "/api/auth/check",
			token:      "",
			wantStatus: http.StatusOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doJSONRequest(t, srv, http.MethodGet, tc.path, nil, tc.token)
			require.Equal(t, tc.wantStatus, rec.Code)
		})
	}
}

func TestDecisionsAndAllowlistWorkflow(t *testing.T) {
	srv, _ := setupTestServer(t, "")

	t.Run("reject invalid duration", func(t *testing.T) {
		rec := doJSONRequest(t, srv, http.MethodPost, "/api/decisions", map[string]any{
			"value":    "203.0.113.10",
			"duration": "not-a-duration",
		}, "")
		require.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("create decision and verify in list and overview", func(t *testing.T) {
		rec := doJSONRequest(t, srv, http.MethodPost, "/api/decisions", map[string]any{
			"value":    "203.0.113.10",
			"duration": "4h",
			"type":     "ban",
			"reason":   "manual-ssh-bruteforce",
		}, "")
		require.Equal(t, http.StatusCreated, rec.Code)

		listRec := doJSONRequest(t, srv, http.MethodGet, "/api/decisions?ip=203.0.113.10", nil, "")
		require.Equal(t, http.StatusOK, listRec.Code)

		var decisions []decisionDTO
		require.NoError(t, json.Unmarshal(listRec.Body.Bytes(), &decisions))
		require.Len(t, decisions, 1)
		require.Equal(t, "203.0.113.10", decisions[0].Value)
		require.Equal(t, "ban", decisions[0].Type)

		ovRec := doJSONRequest(t, srv, http.MethodGet, "/api/overview", nil, "")
		require.Equal(t, http.StatusOK, ovRec.Code)
		var ov map[string]any
		require.NoError(t, json.Unmarshal(ovRec.Body.Bytes(), &ov))
		kpis := ov["kpis"].(map[string]any)
		require.Equal(t, float64(1), kpis["active_decisions"])
	})

	t.Run("allowlist expires existing decision and blocks future manual ban unless bypassed", func(t *testing.T) {
		createAL := doJSONRequest(t, srv, http.MethodPost, "/api/allowlists", map[string]any{
			"name":        "office-ips",
			"description": "Trusted office egress",
		}, "")
		require.Equal(t, http.StatusCreated, createAL.Code)

		addItems := doJSONRequest(t, srv, http.MethodPost, "/api/allowlists/office-ips/items", map[string]any{
			"values":  []string{"203.0.113.0/24"},
			"comment": "corp subnet",
		}, "")
		require.Equal(t, http.StatusOK, addItems.Code)

		var addResp map[string]any
		require.NoError(t, json.Unmarshal(addItems.Body.Bytes(), &addResp))
		require.Equal(t, float64(1), addResp["decisions_expired"])

		// Active decision for 203.0.113.10 must now be expired.
		listRec := doJSONRequest(t, srv, http.MethodGet, "/api/decisions?ip=203.0.113.10", nil, "")
		require.Equal(t, http.StatusOK, listRec.Code)
		var decisions []decisionDTO
		require.NoError(t, json.Unmarshal(listRec.Body.Bytes(), &decisions))
		require.Empty(t, decisions)

		// Re-banning without bypass must fail with 409 Conflict.
		conflictRec := doJSONRequest(t, srv, http.MethodPost, "/api/decisions", map[string]any{
			"value":    "203.0.113.25",
			"duration": "1h",
			"type":     "ban",
		}, "")
		require.Equal(t, http.StatusConflict, conflictRec.Code)

		// Re-banning with bypass_allowlist=true succeeds.
		bypassRec := doJSONRequest(t, srv, http.MethodPost, "/api/decisions", map[string]any{
			"value":            "203.0.113.25",
			"duration":         "1h",
			"type":             "ban",
			"bypass_allowlist": true,
		}, "")
		require.Equal(t, http.StatusCreated, bypassRec.Code)
	})
}

func TestBouncersAndMachinesLifecycle(t *testing.T) {
	srv, _ := setupTestServer(t, "")

	t.Run("bouncer create duplicate and delete", func(t *testing.T) {
		createRec := doJSONRequest(t, srv, http.MethodPost, "/api/bouncers", map[string]any{
			"name": "nginx-edge-01",
		}, "")
		require.Equal(t, http.StatusCreated, createRec.Code)

		var created map[string]any
		require.NoError(t, json.Unmarshal(createRec.Body.Bytes(), &created))
		require.NotEmpty(t, created["api_key"])

		dupRec := doJSONRequest(t, srv, http.MethodPost, "/api/bouncers", map[string]any{
			"name": "nginx-edge-01",
		}, "")
		require.Equal(t, http.StatusConflict, dupRec.Code)

		delRec := doJSONRequest(t, srv, http.MethodDelete, "/api/bouncers/nginx-edge-01", nil, "")
		require.Equal(t, http.StatusOK, delRec.Code)
	})

	t.Run("machine register validate and delete", func(t *testing.T) {
		createRec := doJSONRequest(t, srv, http.MethodPost, "/api/machines", map[string]any{
			"machine_id":    "sensor-node-01",
			"ip_address":    "10.0.1.15",
			"auto_validate": false,
		}, "")
		require.Equal(t, http.StatusCreated, createRec.Code)

		valRec := doJSONRequest(t, srv, http.MethodPost, "/api/machines/sensor-node-01/validate", nil, "")
		require.Equal(t, http.StatusOK, valRec.Code)

		listRec := doJSONRequest(t, srv, http.MethodGet, "/api/machines", nil, "")
		require.Equal(t, http.StatusOK, listRec.Code)
		var machines []machineDTO
		require.NoError(t, json.Unmarshal(listRec.Body.Bytes(), &machines))
		require.Len(t, machines, 1)
		require.True(t, machines[0].IsValidated)

		delRec := doJSONRequest(t, srv, http.MethodDelete, "/api/machines/sensor-node-01", nil, "")
		require.Equal(t, http.StatusOK, delRec.Code)
	})
}

func TestSimulationAndAcquisitions(t *testing.T) {
	srv, _ := setupTestServer(t, "")

	t.Run("toggle scenario and global simulation persists to disk", func(t *testing.T) {
		enableScenario := doJSONRequest(t, srv, http.MethodPut, "/api/simulation", map[string]any{
			"scenario": "crowdsecurity/ssh-bf",
			"enabled":  true,
		}, "")
		require.Equal(t, http.StatusOK, enableScenario.Code)

		getSim := doJSONRequest(t, srv, http.MethodGet, "/api/simulation", nil, "")
		require.Equal(t, http.StatusOK, getSim.Code)
		var simState struct {
			Simulation bool     `json:"simulation"`
			Exclusions []string `json:"exclusions"`
		}
		require.NoError(t, json.Unmarshal(getSim.Body.Bytes(), &simState))
		require.False(t, simState.Simulation)
		require.Contains(t, simState.Exclusions, "crowdsecurity/ssh-bf")

		enableGlobal := doJSONRequest(t, srv, http.MethodPut, "/api/simulation", map[string]any{
			"global": true,
		}, "")
		require.Equal(t, http.StatusOK, enableGlobal.Code)
		require.True(t, srv.isScenarioSimulated("crowdsecurity/ssh-bf"))
	})

	t.Run("acquisition files parsed cleanly", func(t *testing.T) {
		rec := doJSONRequest(t, srv, http.MethodGet, "/api/config/acquisitions", nil, "")
		require.Equal(t, http.StatusOK, rec.Code)

		var resp struct {
			Files []acquisitionFileDTO `json:"files"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.NotEmpty(t, resp.Files)
		require.NotEmpty(t, resp.Files[0].Blocks)
	})

	t.Run("embedded frontend SPA served and unknown API returns 404 JSON", func(t *testing.T) {
		rootRec := doJSONRequest(t, srv, http.MethodGet, "/", nil, "")
		require.Equal(t, http.StatusOK, rootRec.Code)
		require.Contains(t, rootRec.Body.String(), `<div id="root">`)

		api404 := doJSONRequest(t, srv, http.MethodGet, "/api/does-not-exist", nil, "")
		require.Equal(t, http.StatusNotFound, api404.Code)
	})
}
