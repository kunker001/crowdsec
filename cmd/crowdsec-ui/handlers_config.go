package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-openapi/strfmt"
	"gopkg.in/yaml.v3"

	"github.com/crowdsecurity/crowdsec/pkg/models"
)

type allowlistItemDTO struct {
	Value       string `json:"value"`
	Description string `json:"description"`
	Expiration  string `json:"expiration"`
	CreatedAt   string `json:"created_at"`
}

type allowlistDTO struct {
	ID             int                `json:"id"`
	Name           string             `json:"name"`
	Description    string             `json:"description"`
	ConsoleManaged bool               `json:"console_managed"`
	CreatedAt      string             `json:"created_at"`
	UpdatedAt      string             `json:"updated_at"`
	Items          []allowlistItemDTO `json:"items"`
}

func (s *Server) handleListAllowlists(c *gin.Context) {
	ctx := c.Request.Context()
	lists, err := s.db.ListAllowLists(ctx, true)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	out := make([]allowlistDTO, 0, len(lists))
	for _, al := range lists {
		items := make([]allowlistItemDTO, 0, len(al.Edges.AllowlistItems))
		for _, it := range al.Edges.AllowlistItems {
			exp := ""
			if !it.ExpiresAt.IsZero() {
				exp = it.ExpiresAt.UTC().Format(time.RFC3339)
			}
			items = append(items, allowlistItemDTO{
				Value:       it.Value,
				Description: it.Comment,
				Expiration:  exp,
				CreatedAt:   it.CreatedAt.UTC().Format(time.RFC3339),
			})
		}
		out = append(out, allowlistDTO{
			ID:             al.ID,
			Name:           al.Name,
			Description:    al.Description,
			ConsoleManaged: al.FromConsole,
			CreatedAt:      al.CreatedAt.UTC().Format(time.RFC3339),
			UpdatedAt:      al.UpdatedAt.UTC().Format(time.RFC3339),
			Items:          items,
		})
	}

	c.JSON(http.StatusOK, out)
}

type createAllowlistRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func (s *Server) handleCreateAllowlist(c *gin.Context) {
	ctx := c.Request.Context()
	var req createAllowlistRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "allowlist name is required"})
		return
	}

	al, err := s.db.CreateAllowList(ctx, name, strings.TrimSpace(req.Description), "", false)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusCreated, gin.H{"id": al.ID, "name": al.Name})
}

func (s *Server) handleDeleteAllowlist(c *gin.Context) {
	ctx := c.Request.Context()
	name := strings.TrimSpace(c.Param("name"))
	al, err := s.db.GetAllowList(ctx, name, false)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if al.FromConsole {
		c.JSON(http.StatusForbidden, gin.H{"error": "console-managed allowlist cannot be deleted locally"})
		return
	}

	if err := s.db.DeleteAllowList(ctx, name, false); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"deleted": name})
}

type allowlistItemsRequest struct {
	Values     []string `json:"values"`
	Expiration string   `json:"expiration"`
	Comment    string   `json:"comment"`
}

func (s *Server) handleAddAllowlistItems(c *gin.Context) {
	ctx := c.Request.Context()
	name := strings.TrimSpace(c.Param("name"))
	var req allowlistItemsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	al, err := s.db.GetAllowList(ctx, name, true)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if al.FromConsole {
		c.JSON(http.StatusForbidden, gin.H{"error": "console-managed allowlist cannot be modified locally"})
		return
	}

	var expTS time.Time
	if strings.TrimSpace(req.Expiration) != "" {
		dur, parseErr := time.ParseDuration(strings.TrimSpace(req.Expiration))
		if parseErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid expiration duration (use e.g. 24h, 168h)"})
			return
		}
		expTS = time.Now().UTC().Add(dur)
	}

	existing := make(map[string]bool, len(al.Edges.AllowlistItems))
	for _, it := range al.Edges.AllowlistItems {
		existing[it.Value] = true
	}

	toAdd := make([]*models.AllowlistItem, 0, len(req.Values))
	for _, rawVal := range req.Values {
		v := strings.TrimSpace(rawVal)
		if v == "" || existing[v] {
			continue
		}
		existing[v] = true
		toAdd = append(toAdd, &models.AllowlistItem{
			Value:       v,
			Description: strings.TrimSpace(req.Comment),
			Expiration:  strfmt.DateTime(expTS),
		})
	}

	if len(toAdd) == 0 {
		c.JSON(http.StatusOK, gin.H{"added": 0, "decisions_expired": 0})
		return
	}

	added, err := s.db.AddToAllowlist(ctx, al, toAdd)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	expired, _ := s.db.ApplyAllowlistsToExistingDecisions(ctx)

	c.JSON(http.StatusOK, gin.H{
		"added":             added,
		"decisions_expired": expired,
	})
}

func (s *Server) handleRemoveAllowlistItems(c *gin.Context) {
	ctx := c.Request.Context()
	name := strings.TrimSpace(c.Param("name"))
	var req allowlistItemsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	al, err := s.db.GetAllowList(ctx, name, true)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if al.FromConsole {
		c.JSON(http.StatusForbidden, gin.H{"error": "console-managed allowlist cannot be modified locally"})
		return
	}

	cleaned := make([]string, 0, len(req.Values))
	for _, v := range req.Values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	if len(cleaned) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "values required"})
		return
	}

	removed, err := s.db.RemoveFromAllowlist(ctx, al, cleaned...)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"removed": removed})
}

func (s *Server) handleCheckAllowlist(c *gin.Context) {
	ctx := c.Request.Context()
	val := strings.TrimSpace(c.Query("value"))
	if val == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "value query parameter is required"})
		return
	}

	allowlisted, reason, err := s.db.IsAllowlisted(ctx, val)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"value":       val,
		"allowlisted": allowlisted,
		"reason":      reason,
	})
}

type acquisitionFileDTO struct {
	Path   string           `json:"path"`
	Raw    string           `json:"raw"`
	Blocks []map[string]any `json:"blocks"`
}

func (s *Server) collectAcquisitionPaths() []string {
	seen := make(map[string]bool)
	paths := make([]string, 0)
	add := func(p string) {
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			paths = append(paths, clean)
		}
	}

	if s.cfg.Crowdsec != nil {
		for _, f := range s.cfg.Crowdsec.AcquisitionFiles {
			add(f)
		}
		if s.cfg.Crowdsec.AcquisitionFilePath != "" {
			if _, err := os.Stat(s.cfg.Crowdsec.AcquisitionFilePath); err == nil {
				add(s.cfg.Crowdsec.AcquisitionFilePath)
			}
		}
		if s.cfg.Crowdsec.AcquisitionDirPath != "" {
			for _, pattern := range []string{"*.yaml", "*.yml"} {
				matches, _ := filepath.Glob(filepath.Join(s.cfg.Crowdsec.AcquisitionDirPath, pattern))
				for _, m := range matches {
					add(m)
				}
			}
		}
	}

	slices.Sort(paths)
	return paths
}

func parseYAMLDocuments(raw []byte) []map[string]any {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	blocks := make([]map[string]any, 0)
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			break
		}
		if len(doc) > 0 {
			blocks = append(blocks, doc)
		}
	}
	return blocks
}

func (s *Server) handleGetAcquisitions(c *gin.Context) {
	files := s.collectAcquisitionPaths()
	out := make([]acquisitionFileDTO, 0, len(files))

	for _, p := range files {
		content, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		out = append(out, acquisitionFileDTO{
			Path:   p,
			Raw:    string(content),
			Blocks: parseYAMLDocuments(content),
		})
	}

	pathsInfo := gin.H{}
	if s.cfg.ConfigPaths != nil {
		pathsInfo = gin.H{
			"config_dir":      s.cfg.ConfigPaths.ConfigDir,
			"data_dir":        s.cfg.ConfigPaths.DataDir,
			"hub_dir":         s.cfg.ConfigPaths.HubDir,
			"simulation_path": s.cfg.ConfigPaths.SimulationFilePath,
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"files":       out,
		"config_file": s.cfg.FilePath,
		"paths":       pathsInfo,
	})
}
