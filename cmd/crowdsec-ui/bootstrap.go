package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
)

func ensureFileIfMissing(path string, content string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	return os.WriteFile(path, []byte(content), 0o600)
}

// InitDevEnvironment creates a minimal working CrowdSec directory tree and SQLite config
// inside devDir when a user runs crowdsec-ui without an existing /etc/crowdsec installation.
func InitDevEnvironment(devDir string) (string, error) {
	absDir, err := filepath.Abs(devDir)
	if err != nil {
		return "", fmt.Errorf("resolving dev dir: %w", err)
	}

	cfgDir := filepath.Join(absDir, "config")
	dataDir := filepath.Join(absDir, "data")
	hubDir := filepath.Join(cfgDir, "hub")
	notifDir := filepath.Join(cfgDir, "notifications")
	pluginsDir := filepath.Join(absDir, "plugins")
	acquisDir := filepath.Join(cfgDir, "acquis.d")

	for _, d := range []string{cfgDir, dataDir, hubDir, notifDir, pluginsDir, acquisDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return "", fmt.Errorf("creating directory %s: %w", d, err)
		}
	}

	acquisPath := filepath.Join(cfgDir, "acquis.yaml")
	if err := ensureFileIfMissing(acquisPath, "# Add log datasources here\n"); err != nil {
		return "", err
	}

	profilesPath := filepath.Join(cfgDir, "profiles.yaml")
	defaultProfiles := `name: default_ip_remediation
filters:
 - Alert.Remediation == true && Alert.GetScope() == "Ip"
decisions:
 - type: ban
   duration: 4h
on_success: break
`
	if err := ensureFileIfMissing(profilesPath, defaultProfiles); err != nil {
		return "", err
	}

	simPath := filepath.Join(cfgDir, "simulation.yaml")
	if err := ensureFileIfMissing(simPath, "simulation: false\n"); err != nil {
		return "", err
	}

	consolePath := filepath.Join(cfgDir, "console.yaml")
	if err := ensureFileIfMissing(consolePath, "share_manual_decisions: false\nshare_tainted: true\nshare_custom: true\n"); err != nil {
		return "", err
	}

	lapiCredsPath := filepath.Join(cfgDir, "local_api_credentials.yaml")
	if err := ensureFileIfMissing(lapiCredsPath, "url: http://127.0.0.1:8080\nlogin: localhost\npassword: \"\"\n"); err != nil {
		return "", err
	}

	capiCredsPath := filepath.Join(cfgDir, "online_api_credentials.yaml")
	if err := ensureFileIfMissing(capiCredsPath, "url: https://api.crowdsec.net/\n"); err != nil {
		return "", err
	}

	dbPath := filepath.Join(dataDir, "crowdsec.db")
	indexPath := filepath.Join(hubDir, ".index.json")
	if err := ensureFileIfMissing(indexPath, "{}\n"); err != nil {
		return "", err
	}

	cfgPath := filepath.Join(cfgDir, "config.yaml")
	cfgContent := fmt.Sprintf(`common:
  log_media: stdout
  log_level: info
config_paths:
  config_dir: %q
  data_dir: %q
  simulation_path: %q
  hub_dir: %q
  index_path: %q
  notification_dir: %q
  plugin_dir: %q
crowdsec_service:
  acquisition_path: %q
  acquisition_dir: %q
  parser_routines: 1
cscli:
  output: human
db_config:
  type: sqlite
  db_path: %q
  use_wal: true
api:
  client:
    credentials_path: %q
  server:
    enable: true
    listen_uri: 127.0.0.1:8080
    profiles_path: %q
    console_path: %q
    online_client:
      credentials_path: %q
prometheus:
  enabled: true
  level: full
  listen_addr: 127.0.0.1
  listen_port: 6060
`,
		filepath.ToSlash(cfgDir),
		filepath.ToSlash(dataDir),
		filepath.ToSlash(simPath),
		filepath.ToSlash(hubDir),
		filepath.ToSlash(indexPath),
		filepath.ToSlash(notifDir),
		filepath.ToSlash(pluginsDir),
		filepath.ToSlash(acquisPath),
		filepath.ToSlash(acquisDir),
		filepath.ToSlash(dbPath),
		filepath.ToSlash(lapiCredsPath),
		filepath.ToSlash(profilesPath),
		filepath.ToSlash(consolePath),
		filepath.ToSlash(capiCredsPath),
	)

	if err := ensureFileIfMissing(cfgPath, cfgContent); err != nil {
		return "", err
	}

	return cfgPath, nil
}

// LoadUIConfig loads a CrowdSec configuration file and initializes DB, LAPI, Agent, and Simulation sub-configs.
func LoadUIConfig(configPath string, devDir string) (*csconfig.Config, error) {
	if devDir != "" {
		generatedPath, err := InitDevEnvironment(devDir)
		if err != nil {
			return nil, err
		}
		configPath = generatedPath
	}

	cfg, _, err := csconfig.NewConfig(configPath, false, false, true)
	if err != nil {
		return nil, fmt.Errorf("loading config %s: %w", configPath, err)
	}

	if err := cfg.LoadDBConfig(true); err != nil {
		return nil, fmt.Errorf("loading db config: %w", err)
	}

	if cfg.API != nil && cfg.API.Server != nil && cfg.API.Server.OnlineClient != nil && cfg.API.Server.OnlineClient.CredentialsFilePath != "" {
		_ = cfg.API.Server.OnlineClient.Load()
	}

	// Best-effort loads for optional agent/client/simulation sections.
	_ = cfg.LoadCrowdsec()
	_ = cfg.LoadAPIClient()
	_ = cfg.LoadSimulation()

	return cfg, nil
}
