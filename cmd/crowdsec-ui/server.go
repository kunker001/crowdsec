package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-openapi/strfmt"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
	"github.com/crowdsecurity/crowdsec/pkg/database"
)

//go:embed all:static
var embeddedStatic embed.FS

type Server struct {
	cfg        *csconfig.Config
	db         *database.Client
	geoFW      *GeoFirewallManager
	adminToken string
	hubMu      sync.Mutex
	router     *gin.Engine
}

func NewServer(ctx context.Context, cfg *csconfig.Config, adminToken string) (*Server, error) {
	if cfg.DbConfig == nil {
		return nil, fmt.Errorf("db_config is missing in %s", cfg.FilePath)
	}

	dbClient, err := database.NewClient(ctx, cfg.DbConfig, cfg.DbConfig.NewLogger())
	if err != nil {
		return nil, fmt.Errorf("connecting to database: %w", err)
	}

	gin.SetMode(gin.ReleaseMode)
	router := gin.New()
	router.Use(gin.Recovery())

	srv := &Server{
		cfg:        cfg,
		db:         dbClient,
		geoFW:      NewGeoFirewallManager(resolveGeoStateDir(cfg), nil),
		adminToken: strings.TrimSpace(adminToken),
		router:     router,
	}

	srv.geoFW.Start(ctx)
	srv.registerRoutes()
	return srv, nil
}

func (s *Server) Router() *gin.Engine {
	return s.router
}

func (s *Server) Close() {
	if s.geoFW != nil {
		s.geoFW.Close()
	}
	if s.db != nil && s.db.Ent != nil {
		_ = s.db.Ent.Close()
	}
}

func (s *Server) corsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := c.GetHeader("Origin")
		if origin != "" {
			c.Header("Access-Control-Allow-Origin", origin)
			c.Header("Vary", "Origin")
			c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Admin-Token")
		}
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

func (s *Server) extractToken(c *gin.Context) string {
	auth := strings.TrimSpace(c.GetHeader("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return strings.TrimSpace(c.GetHeader("X-Admin-Token"))
}

func (s *Server) tokenValid(candidate string) bool {
	if s.adminToken == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(s.adminToken)) == 1
}

func (s *Server) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if s.adminToken == "" {
			c.Next()
			return
		}
		tok := s.extractToken(c)
		if !s.tokenValid(tok) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error":         "unauthorized",
				"auth_required": true,
			})
			return
		}
		c.Next()
	}
}

func (s *Server) registerRoutes() {
	s.router.Use(s.corsMiddleware())

	s.router.GET("/api/auth/check", func(c *gin.Context) {
		tok := s.extractToken(c)
		c.JSON(http.StatusOK, gin.H{
			"auth_required": s.adminToken != "",
			"authenticated": s.tokenValid(tok),
		})
	})

	api := s.router.Group("/api")
	api.Use(s.authMiddleware())
	{
		api.GET("/overview", s.handleOverview)

		api.GET("/alerts", s.handleListAlerts)
		api.GET("/alerts/:id", s.handleGetAlert)
		api.DELETE("/alerts/:id", s.handleDeleteAlert)

		api.GET("/decisions", s.handleListDecisions)
		api.POST("/decisions", s.handleAddDecision)
		api.DELETE("/decisions/:id", s.handleDeleteDecisionByID)
		api.DELETE("/decisions", s.handleDeleteDecisions)

		api.GET("/bouncers", s.handleListBouncers)
		api.POST("/bouncers", s.handleCreateBouncer)
		api.DELETE("/bouncers/:name", s.handleDeleteBouncer)

		api.GET("/machines", s.handleListMachines)
		api.POST("/machines", s.handleCreateMachine)
		api.POST("/machines/:id/validate", s.handleValidateMachine)
		api.DELETE("/machines/:id", s.handleDeleteMachine)

		api.GET("/hub/items", s.handleListHubItems)
		api.GET("/hub/item", s.handleInspectHubItem)
		api.POST("/hub/update", s.handleUpdateHub)
		api.POST("/hub/upgrade", s.handleUpgradeHub)
		api.POST("/hub/install", s.handleInstallHubItem)
		api.POST("/hub/remove", s.handleRemoveHubItem)

		api.GET("/simulation", s.handleGetSimulation)
		api.PUT("/simulation", s.handleUpdateSimulation)

		api.GET("/allowlists", s.handleListAllowlists)
		api.POST("/allowlists", s.handleCreateAllowlist)
		api.DELETE("/allowlists/:name", s.handleDeleteAllowlist)
		api.POST("/allowlists/:name/items", s.handleAddAllowlistItems)
		api.DELETE("/allowlists/:name/items", s.handleRemoveAllowlistItems)
		api.GET("/allowlists/check", s.handleCheckAllowlist)

		api.GET("/config/acquisitions", s.handleGetAcquisitions)

		api.GET("/geo-firewall/status", s.handleGetGeoFirewallStatus)
		api.POST("/geo-firewall/enable", s.handleEnableGeoFirewall)
		api.POST("/geo-firewall/disable", s.handleDisableGeoFirewall)
		api.POST("/geo-firewall/update", s.handleUpdateGeoFirewallCIDRs)
		api.PUT("/geo-firewall/config", s.handleUpdateGeoFirewallConfig)
		api.POST("/geo-firewall/allowlist", s.handleAddGeoFirewallAllowlist)
		api.DELETE("/geo-firewall/allowlist", s.handleRemoveGeoFirewallAllowlist)
	}

	staticSub, err := fs.Sub(embeddedStatic, "static")
	if err == nil {
		fileServer := http.FileServer(http.FS(staticSub))
		s.router.NoRoute(func(c *gin.Context) {
			if strings.HasPrefix(c.Request.URL.Path, "/api/") {
				c.JSON(http.StatusNotFound, gin.H{"error": "endpoint not found"})
				return
			}

			cleanPath := strings.TrimPrefix(c.Request.URL.Path, "/")
			if cleanPath != "" {
				if f, openErr := staticSub.Open(cleanPath); openErr == nil {
					_ = f.Close()
					fileServer.ServeHTTP(c.Writer, c.Request)
					return
				}
			}

			indexBytes, readErr := fs.ReadFile(staticSub, "index.html")
			if readErr != nil {
				c.String(http.StatusNotFound, "UI bundle missing")
				return
			}
			c.Data(http.StatusOK, "text/html; charset=utf-8", indexBytes)
		})
	}
}

// lapiStatus checks whether the configured Local API HTTP endpoint is reachable.
func (s *Server) lapiStatus(ctx context.Context) (urlStr string, online bool) {
	if s.cfg.API != nil && s.cfg.API.Client != nil && s.cfg.API.Client.Credentials != nil && s.cfg.API.Client.Credentials.URL != "" {
		urlStr = s.cfg.API.Client.Credentials.URL
	} else if s.cfg.API != nil && s.cfg.API.Server != nil && s.cfg.API.Server.ListenURI != "" {
		urlStr = "http://" + s.cfg.API.Server.ListenURI
	}

	if urlStr == "" {
		return "", false
	}

	healthURL := strings.TrimRight(urlStr, "/") + "/health"
	reqCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, healthURL, http.NoBody)
	if err != nil {
		return urlStr, false
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return urlStr, false
	}
	defer resp.Body.Close()

	return urlStr, resp.StatusCode >= 200 && resp.StatusCode < 500
}

// newLAPIClient returns an authenticated LAPI client if credentials are configured and LAPI is reachable.
func (s *Server) newLAPIClient(ctx context.Context) (*apiclient.ApiClient, bool) {
	if s.cfg.API == nil || s.cfg.API.Client == nil || s.cfg.API.Client.Credentials == nil {
		return nil, false
	}
	creds := s.cfg.API.Client.Credentials
	if creds.URL == "" || creds.Login == "" || creds.Password == "" {
		return nil, false
	}

	_, online := s.lapiStatus(ctx)
	if !online {
		return nil, false
	}

	parsedURL, err := url.Parse(creds.URL)
	if err != nil {
		return nil, false
	}

	client := apiclient.NewClient(&apiclient.Config{
		MachineID:     creds.Login,
		Password:      strfmt.Password(creds.Password),
		URL:           parsedURL,
		VersionPrefix: "v1",
	})
	return client, true
}
