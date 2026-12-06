package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"

	"github.com/crowdsecurity/crowdsec/cmd/crowdsec-cli/core/require"
	"github.com/crowdsecurity/crowdsec/pkg/cwhub"
	"github.com/crowdsecurity/crowdsec/pkg/hubops"
)

func (s *Server) loadHub() (*cwhub.Hub, error) {
	if s.cfg.Hub == nil {
		return nil, errors.New("hub paths are not configured")
	}
	quietLogger := logrus.New()
	quietLogger.SetOutput(io.Discard)

	hub, err := cwhub.NewHub(s.cfg.Hub, quietLogger)
	if err != nil {
		return nil, err
	}
	if err := hub.Load(); err != nil {
		return nil, err
	}
	return hub, nil
}

func (s *Server) isScenarioSimulated(name string) bool {
	if s.cfg.Cscli == nil {
		return false
	}
	simCfg := s.cfg.Cscli.SimulationConfig
	excluded := slices.Contains(simCfg.Exclusions, name)
	if simCfg.Simulation {
		return !excluded
	}
	return excluded
}

type hubItemDTO struct {
	Type                 string   `json:"type"`
	Name                 string   `json:"name"`
	Stage                string   `json:"stage,omitempty"`
	Description          string   `json:"description"`
	Version              string   `json:"version"`
	LocalVersion         string   `json:"local_version,omitempty"`
	LocalPath            string   `json:"local_path,omitempty"`
	Installed            bool     `json:"installed"`
	Downloaded           bool     `json:"downloaded"`
	UpToDate             bool     `json:"up_to_date"`
	Tainted              bool     `json:"tainted"`
	Local                bool     `json:"local"`
	Simulated            bool     `json:"simulated"`
	BelongsToCollections []string `json:"belongs_to_collections,omitempty"`
}

func (s *Server) handleListHubItems(c *gin.Context) {
	s.hubMu.Lock()
	defer s.hubMu.Unlock()

	hub, err := s.loadHub()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	filterType := strings.TrimSpace(c.Query("type"))
	installedOnly := c.Query("installed") == "true"
	search := strings.ToLower(strings.TrimSpace(c.Query("search")))

	typesToScan := cwhub.ItemTypes
	if filterType != "" && filterType != "all" {
		typesToScan = []string{filterType}
	}

	items := make([]hubItemDTO, 0, 128)
	countsByType := make(map[string]int, len(cwhub.ItemTypes))
	installedByType := make(map[string]int, len(cwhub.ItemTypes))

	for _, t := range cwhub.ItemTypes {
		allOfType := hub.GetItemsByType(t, true)
		countsByType[t] = len(allOfType)
		for _, it := range allOfType {
			if it.State.IsInstalled() {
				installedByType[t]++
			}
		}
	}

	for _, t := range typesToScan {
		for _, it := range hub.GetItemsByType(t, true) {
			if installedOnly && !it.State.IsInstalled() {
				continue
			}
			if search != "" {
				haystack := strings.ToLower(it.Name + " " + it.Description)
				if !strings.Contains(haystack, search) {
					continue
				}
			}
			sim := false
			if it.Type == cwhub.SCENARIOS {
				sim = s.isScenarioSimulated(it.Name)
			}
			items = append(items, hubItemDTO{
				Type:                 it.Type,
				Name:                 it.Name,
				Stage:                it.Stage,
				Description:          it.Description,
				Version:              it.Version,
				LocalVersion:         it.State.LocalVersion,
				LocalPath:            it.State.LocalPath,
				Installed:            it.State.IsInstalled(),
				Downloaded:           it.State.IsDownloaded(),
				UpToDate:             it.State.UpToDate,
				Tainted:              it.State.Tainted,
				Local:                it.State.IsLocal(),
				Simulated:            sim,
				BelongsToCollections: it.State.BelongsToCollections,
			})
		}
	}

	slices.SortFunc(items, func(a, b hubItemDTO) int {
		if a.Installed != b.Installed {
			if a.Installed {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(a.Type, b.Type); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})

	c.JSON(http.StatusOK, gin.H{
		"items":             items,
		"item_types":        cwhub.ItemTypes,
		"counts_by_type":    countsByType,
		"installed_by_type": installedByType,
		"warnings":          hub.Warnings,
	})
}

func (s *Server) handleInspectHubItem(c *gin.Context) {
	s.hubMu.Lock()
	defer s.hubMu.Unlock()

	itemType := strings.TrimSpace(c.Query("type"))
	itemName := strings.TrimSpace(c.Query("name"))
	if itemType == "" || itemName == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "type and name query parameters are required"})
		return
	}

	hub, err := s.loadHub()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	item := hub.GetItem(itemType, itemName)
	if item == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": fmt.Sprintf("%s '%s' not found", itemType, itemName)})
		return
	}

	content := item.Content
	if item.State.LocalPath != "" {
		if diskBytes, readErr := os.ReadFile(item.State.LocalPath); readErr == nil {
			content = string(diskBytes)
		}
	} else if item.State.DownloadPath != "" {
		if diskBytes, readErr := os.ReadFile(item.State.DownloadPath); readErr == nil {
			content = string(diskBytes)
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"item":      *item,
		"content":   content,
		"simulated": item.Type == cwhub.SCENARIOS && s.isScenarioSimulated(item.Name),
	})
}

func (s *Server) hubDownloader(ctx context.Context) (*cwhub.Downloader, error) {
	downloader, err := require.HubDownloader(ctx, s.cfg)
	if err == nil {
		return downloader, nil
	}
	// Fallback to master branch if version.crowdsec.net is unreachable or dev build has no semver tag.
	return &cwhub.Downloader{
		Branch:      "master",
		URLTemplate: s.cfg.Cscli.HubURLTemplate,
	}, nil
}

func (s *Server) handleUpdateHub(c *gin.Context) {
	s.hubMu.Lock()
	defer s.hubMu.Unlock()

	ctx := c.Request.Context()
	if s.cfg.Hub == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "hub configuration missing"})
		return
	}

	quietLogger := logrus.New()
	quietLogger.SetOutput(io.Discard)
	hub, err := cwhub.NewHub(s.cfg.Hub, quietLogger)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	provider, err := s.hubDownloader(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	updated, err := hub.Update(ctx, provider, s.cfg.Cscli.HubWithContent)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"updated": updated})
}

func (s *Server) handleUpgradeHub(c *gin.Context) {
	s.hubMu.Lock()
	defer s.hubMu.Unlock()

	ctx := c.Request.Context()
	hub, err := s.loadHub()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	provider, err := s.hubDownloader(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	plan := hubops.NewActionPlan(hub)
	for _, itemType := range cwhub.ItemTypes {
		for _, item := range hub.GetInstalledByType(itemType, true) {
			if err := plan.AddCommand(hubops.NewDownloadCommand(item, provider, false)); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
		}
	}
	if err := plan.AddCommand(hubops.NewDataRefreshCommand(false)); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := plan.Execute(ctx, false, false, false, false); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"reload_needed": plan.ReloadNeeded})
}

type hubActionRequest struct {
	Type         string `json:"type"`
	Name         string `json:"name"`
	Force        bool   `json:"force"`
	Purge        bool   `json:"purge"`
	DownloadOnly bool   `json:"download_only"`
}

func (s *Server) handleInstallHubItem(c *gin.Context) {
	s.hubMu.Lock()
	defer s.hubMu.Unlock()

	ctx := c.Request.Context()
	var req hubActionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	hub, err := s.loadHub()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	item := hub.GetItem(strings.TrimSpace(req.Type), strings.TrimSpace(req.Name))
	if item == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": fmt.Sprintf("%s '%s' not found in hub index (run Hub Update first)", req.Type, req.Name)})
		return
	}

	provider, err := s.hubDownloader(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	plan := hubops.NewActionPlan(hub)
	if err := plan.AddCommand(hubops.NewDownloadCommand(item, provider, req.Force)); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !req.DownloadOnly {
		if err := plan.AddCommand(hubops.NewEnableCommand(item, req.Force)); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	if err := plan.Execute(ctx, false, false, false, false); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"installed":     item.Name,
		"reload_needed": plan.ReloadNeeded,
	})
}

func (s *Server) handleRemoveHubItem(c *gin.Context) {
	s.hubMu.Lock()
	defer s.hubMu.Unlock()

	ctx := c.Request.Context()
	var req hubActionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	hub, err := s.loadHub()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	item := hub.GetItem(strings.TrimSpace(req.Type), strings.TrimSpace(req.Name))
	if item == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": fmt.Sprintf("%s '%s' not found", req.Type, req.Name)})
		return
	}

	parents := item.InstalledParents()
	if !req.Force && len(parents) > 0 {
		parentNames := make([]string, 0, len(parents))
		for _, p := range parents {
			parentNames = append(parentNames, p.Name)
		}
		c.JSON(http.StatusConflict, gin.H{
			"error":   fmt.Sprintf("%s belongs to installed collection(s): %s (enable Force to remove)", item.Name, strings.Join(parentNames, ", ")),
			"parents": parentNames,
		})
		return
	}

	plan := hubops.NewActionPlan(hub)
	if err := plan.AddCommand(hubops.NewDisableCommand(item, req.Force)); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Purge {
		if err := plan.AddCommand(hubops.NewPurgeCommand(item, req.Force)); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	if err := plan.Execute(ctx, false, false, false, false); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"removed":       item.Name,
		"reload_needed": plan.ReloadNeeded,
	})
}

func (s *Server) handleGetSimulation(c *gin.Context) {
	s.hubMu.Lock()
	defer s.hubMu.Unlock()

	_ = s.cfg.LoadSimulation()
	exclusions := s.cfg.Cscli.SimulationConfig.Exclusions
	if exclusions == nil {
		exclusions = []string{}
	}

	c.JSON(http.StatusOK, gin.H{
		"simulation": s.cfg.Cscli.SimulationConfig.Simulation,
		"exclusions": exclusions,
		"file_path":  s.cfg.ConfigPaths.SimulationFilePath,
	})
}

type updateSimulationRequest struct {
	Global   *bool  `json:"global,omitempty"`
	Scenario string `json:"scenario,omitempty"`
	Enabled  *bool  `json:"enabled,omitempty"`
}

func (s *Server) handleUpdateSimulation(c *gin.Context) {
	s.hubMu.Lock()
	defer s.hubMu.Unlock()

	var req updateSimulationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if s.cfg.ConfigPaths == nil || s.cfg.ConfigPaths.SimulationFilePath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "simulation_path is not configured"})
		return
	}

	_ = s.cfg.LoadSimulation()
	simCfg := &s.cfg.Cscli.SimulationConfig

	if req.Global != nil {
		simCfg.Simulation = *req.Global
		simCfg.Exclusions = []string{}
	} else if req.Scenario != "" && req.Enabled != nil {
		scenario := strings.TrimSpace(req.Scenario)
		wantSim := *req.Enabled
		idx := slices.Index(simCfg.Exclusions, scenario)
		if simCfg.Simulation {
			// Global simulation ON: exclusions list scenarios NOT in simulation.
			if wantSim && idx >= 0 {
				simCfg.Exclusions = slices.Delete(simCfg.Exclusions, idx, idx+1)
			} else if !wantSim && idx < 0 {
				simCfg.Exclusions = append(simCfg.Exclusions, scenario)
			}
		} else {
			// Global simulation OFF: exclusions list scenarios IN simulation.
			if wantSim && idx < 0 {
				simCfg.Exclusions = append(simCfg.Exclusions, scenario)
			} else if !wantSim && idx >= 0 {
				simCfg.Exclusions = slices.Delete(simCfg.Exclusions, idx, idx+1)
			}
		}
	} else {
		c.JSON(http.StatusBadRequest, gin.H{"error": "specify either 'global' or both 'scenario' and 'enabled'"})
		return
	}

	raw, err := yaml.Marshal(simCfg)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	if err := os.WriteFile(s.cfg.ConfigPaths.SimulationFilePath, raw, 0o644); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	exclusions := simCfg.Exclusions
	if exclusions == nil {
		exclusions = []string{}
	}

	c.JSON(http.StatusOK, gin.H{
		"simulation":    simCfg.Simulation,
		"exclusions":    exclusions,
		"reload_needed": true,
	})
}
