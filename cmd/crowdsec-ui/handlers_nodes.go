package main

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-openapi/strfmt"

	middlewares "github.com/crowdsecurity/crowdsec/pkg/apiserver/middlewares/v1"
	"github.com/crowdsecurity/crowdsec/pkg/database"
	"github.com/crowdsecurity/crowdsec/pkg/types"
)

type bouncerDTO struct {
	ID          int    `json:"id"`
	Name        string `json:"name"`
	IPAddress   string `json:"ip_address"`
	Revoked     bool   `json:"revoked"`
	LastPull    string `json:"last_pull"`
	Type        string `json:"type"`
	Version     string `json:"version"`
	OS          string `json:"os"`
	AuthType    string `json:"auth_type"`
	AutoCreated bool   `json:"auto_created"`
	CreatedAt   string `json:"created_at"`
}

func (s *Server) handleListBouncers(c *gin.Context) {
	ctx := c.Request.Context()
	bouncers, err := s.db.ListBouncers(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	out := make([]bouncerDTO, 0, len(bouncers))
	for _, b := range bouncers {
		lastPull := ""
		if b.LastPull != nil {
			lastPull = b.LastPull.UTC().Format(time.RFC3339)
		}
		osInfo := strings.Trim(strings.Join([]string{b.Osname, b.Osversion}, "/"), "/")
		out = append(out, bouncerDTO{
			ID:          b.ID,
			Name:        b.Name,
			IPAddress:   b.IPAddress,
			Revoked:     b.Revoked,
			LastPull:    lastPull,
			Type:        b.Type,
			Version:     b.Version,
			OS:          osInfo,
			AuthType:    b.AuthType,
			AutoCreated: b.AutoCreated,
			CreatedAt:   b.CreatedAt.UTC().Format(time.RFC3339),
		})
	}

	c.JSON(http.StatusOK, out)
}

type createBouncerRequest struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

func (s *Server) handleCreateBouncer(c *gin.Context) {
	ctx := c.Request.Context()
	var req createBouncerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "bouncer name is required"})
		return
	}

	key := strings.TrimSpace(req.Key)
	var err error
	if key == "" {
		key, err = middlewares.GenerateAPIKey(32)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("generating api key: %v", err)})
			return
		}
	}

	b, err := s.db.CreateBouncer(ctx, name, "", middlewares.HashSHA512(key), types.ApiKeyAuthType, false)
	if err != nil {
		status := http.StatusBadRequest
		var existsErr *database.BouncerExistsError
		if errors.As(err, &existsErr) {
			status = http.StatusConflict
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"name":       b.Name,
		"api_key":    key,
		"created_at": b.CreatedAt.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleDeleteBouncer(c *gin.Context) {
	ctx := c.Request.Context()
	name := strings.TrimSpace(c.Param("name"))
	if name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "bouncer name is required"})
		return
	}

	if err := s.db.DeleteBouncer(ctx, name); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"deleted": name})
}

type machineDTO struct {
	ID            int              `json:"id"`
	MachineID     string           `json:"machine_id"`
	IPAddress     string           `json:"ip_address"`
	IsValidated   bool             `json:"is_validated"`
	IsActive      bool             `json:"is_active"`
	LastHeartbeat string           `json:"last_heartbeat"`
	HeartbeatAge  string           `json:"heartbeat_age"`
	Version       string           `json:"version"`
	OS            string           `json:"os"`
	AuthType      string           `json:"auth_type"`
	Features      []string         `json:"features"`
	Datasources   map[string]int64 `json:"datasources"`
	UpdatedAt     string           `json:"updated_at"`
	CreatedAt     string           `json:"created_at"`
}

func (s *Server) handleListMachines(c *gin.Context) {
	ctx := c.Request.Context()
	now := time.Now().UTC()

	machines, err := s.db.ListMachines(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	out := make([]machineDTO, 0, len(machines))
	for _, m := range machines {
		hbStr := ""
		hbAge := "-"
		active := false
		if m.LastHeartbeat != nil {
			hbStr = m.LastHeartbeat.UTC().Format(time.RFC3339)
			elapsed := now.Sub(*m.LastHeartbeat)
			hbAge = elapsed.Truncate(time.Second).String()
			active = elapsed <= 2*time.Minute
		}
		osInfo := strings.Trim(strings.Join([]string{m.Osname, m.Osversion}, "/"), "/")
		features := m.Features
		if features == nil {
			features = []string{}
		}
		datasources := m.Datasources
		if datasources == nil {
			datasources = map[string]int64{}
		}
		out = append(out, machineDTO{
			ID:            m.ID,
			MachineID:     m.MachineId,
			IPAddress:     m.IpAddress,
			IsValidated:   m.IsValidated,
			IsActive:      active,
			LastHeartbeat: hbStr,
			HeartbeatAge:  hbAge,
			Version:       m.Version,
			OS:            osInfo,
			AuthType:      m.AuthType,
			Features:      features,
			Datasources:   datasources,
			UpdatedAt:     m.UpdatedAt.UTC().Format(time.RFC3339),
			CreatedAt:     m.CreatedAt.UTC().Format(time.RFC3339),
		})
	}

	c.JSON(http.StatusOK, out)
}

type createMachineRequest struct {
	MachineID    string `json:"machine_id"`
	Password     string `json:"password"`
	IPAddress    string `json:"ip_address"`
	AutoValidate bool   `json:"auto_validate"`
}

func (s *Server) handleCreateMachine(c *gin.Context) {
	ctx := c.Request.Context()
	var req createMachineRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	machineID := strings.TrimSpace(req.MachineID)
	if machineID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "machine_id is required"})
		return
	}

	pwdStr := strings.TrimSpace(req.Password)
	var err error
	if pwdStr == "" {
		pwdStr, err = middlewares.GenerateAPIKey(32)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}

	pwd := strfmt.Password(pwdStr)
	m, err := s.db.CreateMachine(ctx, &machineID, &pwd, strings.TrimSpace(req.IPAddress), req.AutoValidate, false, types.PasswordAuthType)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"machine_id":   m.MachineId,
		"password":     pwdStr,
		"is_validated": m.IsValidated,
	})
}

func (s *Server) handleValidateMachine(c *gin.Context) {
	ctx := c.Request.Context()
	machineID := strings.TrimSpace(c.Param("id"))
	if machineID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "machine id is required"})
		return
	}

	if err := s.db.ValidateMachine(ctx, machineID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"validated": machineID})
}

func (s *Server) handleDeleteMachine(c *gin.Context) {
	ctx := c.Request.Context()
	machineID := strings.TrimSpace(c.Param("id"))
	if machineID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "machine id is required"})
		return
	}

	if err := s.db.DeleteWatcher(ctx, machineID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"deleted": machineID})
}
