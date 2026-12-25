package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
)

func main() {
	var (
		configPath  string
		listenAddr  string
		adminToken  string
		devDir      string
		geoStateDir string
	)

	rootCmd := &cobra.Command{
		Use:   "crowdsec-ui",
		Short: "Standalone web management console for CrowdSec Security Engine",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if adminToken == "" {
				adminToken = os.Getenv("CROWDSEC_UI_TOKEN")
			}
			if geoStateDir != "" {
				_ = os.Setenv("CROWDSEC_UI_GEO_DIR", geoStateDir)
			}

			cfg, err := LoadUIConfig(configPath, devDir)
			if err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			srv, err := NewServer(ctx, cfg, adminToken)
			if err != nil {
				return err
			}
			defer srv.Close()

			httpSrv := &http.Server{
				Addr:              listenAddr,
				Handler:           srv.Router(),
				ReadHeaderTimeout: 10 * time.Second,
			}

			errCh := make(chan error, 1)
			go func() {
				log.Infof("CrowdSec Management UI listening on http://%s (config: %s)", listenAddr, cfg.FilePath)
				if adminToken != "" {
					log.Info("Admin token authentication is enabled")
				}
				if serveErr := httpSrv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
					errCh <- serveErr
				}
			}()

			select {
			case <-ctx.Done():
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = httpSrv.Shutdown(shutdownCtx)
				return nil
			case serveErr := <-errCh:
				return fmt.Errorf("http server error: %w", serveErr)
			}
		},
	}

	flags := rootCmd.Flags()
	flags.StringVarP(&configPath, "config", "c", csconfig.DefaultConfigPath("config.yaml"), "path to CrowdSec config.yaml")
	flags.StringVarP(&listenAddr, "listen", "l", "127.0.0.1:8090", "HTTP address:port to listen on")
	flags.StringVar(&adminToken, "token", "", "optional admin bearer token (or set CROWDSEC_UI_TOKEN)")
	flags.StringVar(&devDir, "dev-dir", "", "initialize and run against a self-contained CrowdSec config/SQLite directory")
	flags.StringVar(&geoStateDir, "geo-state-dir", "", "directory for built-in geo-firewall config and CIDR cache (or set CROWDSEC_UI_GEO_DIR)")

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
