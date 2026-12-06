package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	v1 "github.com/crowdsecurity/crowdsec/pkg/apiserver/controllers/v1"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/decision"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/crowdsecurity/crowdsec/pkg/types"
)

type decisionDTO struct {
	ID        int    `json:"id"`
	UUID      string `json:"uuid"`
	Scope     string `json:"scope"`
	Value     string `json:"value"`
	Type      string `json:"type"`
	Scenario  string `json:"scenario"`
	Origin    string `json:"origin"`
	Simulated bool   `json:"simulated"`
	Until     string `json:"until"`
	Remaining string `json:"remaining"`
	AlertID   int    `json:"alert_id,omitempty"`
	Country   string `json:"country,omitempty"`
	ASName    string `json:"as_name,omitempty"`
}

func (s *Server) handleListAlerts(c *gin.Context) {
	ctx := c.Request.Context()
	query := c.Request.URL.Query()
	if query.Get("limit") == "" {
		qCopy := make(url.Values, len(query)+1)
		for k, v := range query {
			qCopy[k] = v
		}
		qCopy.Set("limit", "100")
		query = qCopy
	}

	alerts, err := s.db.QueryAlertWithFilter(ctx, query)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	formatted := v1.FormatAlerts(alerts)
	c.JSON(http.StatusOK, formatted)
}

func (s *Server) handleGetAlert(c *gin.Context) {
	ctx := c.Request.Context()
	alertID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid alert id"})
		return
	}

	item, err := s.db.GetAlertByID(ctx, alertID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, v1.FormatOneAlert(item))
}

func (s *Server) handleDeleteAlert(c *gin.Context) {
	ctx := c.Request.Context()
	alertID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid alert id"})
		return
	}

	if err := s.db.DeleteAlertByID(ctx, alertID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"deleted": 1})
}

func (s *Server) handleListDecisions(c *gin.Context) {
	ctx := c.Request.Context()
	now := time.Now().UTC()

	q := s.db.Ent.Decision.Query().
		Where(decision.UntilGT(now)).
		WithOwner().
		Order(ent.Desc(decision.FieldID))

	if val := strings.TrimSpace(c.Query("value")); val != "" {
		q = q.Where(decision.ValueContainsFold(val))
	}
	if ip := strings.TrimSpace(c.Query("ip")); ip != "" {
		q = q.Where(decision.ValueEQ(ip))
	}
	if decType := strings.TrimSpace(c.Query("type")); decType != "" {
		q = q.Where(decision.TypeEQ(decType))
	}
	if origin := strings.TrimSpace(c.Query("origin")); origin != "" {
		q = q.Where(decision.OriginEQ(origin))
	}
	if scenario := strings.TrimSpace(c.Query("scenario")); scenario != "" {
		q = q.Where(decision.ScenarioContainsFold(scenario))
	}
	if c.Query("exclude_capi") == "true" {
		q = q.Where(decision.OriginNEQ(types.CAPIOrigin), decision.OriginNEQ(types.ListOrigin))
	}
	if c.Query("include_simulated") == "false" {
		q = q.Where(decision.SimulatedEQ(false))
	}

	limit := 200
	if lStr := c.Query("limit"); lStr != "" {
		if parsed, parseErr := strconv.Atoi(lStr); parseErr == nil && parsed > 0 && parsed <= 2000 {
			limit = parsed
		}
	}

	rows, err := q.Limit(limit).All(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	out := make([]decisionDTO, 0, len(rows))
	for _, d := range rows {
		var rem, untilStr string
		if d.Until != nil {
			rem = time.Until(*d.Until).Round(time.Second).String()
			untilStr = d.Until.UTC().Format(time.RFC3339)
		}
		dto := decisionDTO{
			ID:        d.ID,
			UUID:      d.UUID,
			Scope:     d.Scope,
			Value:     d.Value,
			Type:      d.Type,
			Scenario:  d.Scenario,
			Origin:    d.Origin,
			Simulated: d.Simulated,
			Until:     untilStr,
			Remaining: rem,
		}
		if d.Edges.Owner != nil {
			dto.AlertID = d.Edges.Owner.ID
			dto.Country = d.Edges.Owner.SourceCountry
			dto.ASName = d.Edges.Owner.SourceAsName
		}
		out = append(out, dto)
	}

	c.JSON(http.StatusOK, out)
}

type addDecisionRequest struct {
	Scope           string `json:"scope"`
	Value           string `json:"value"`
	Duration        string `json:"duration"`
	Type            string `json:"type"`
	Reason          string `json:"reason"`
	BypassAllowlist bool   `json:"bypass_allowlist"`
}

func (s *Server) handleAddDecision(c *gin.Context) {
	ctx := c.Request.Context()
	var req addDecisionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	value := strings.TrimSpace(req.Value)
	if value == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "value (IP, CIDR, or identifier) is required"})
		return
	}

	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		if strings.Contains(value, "/") {
			scope = types.Range
		} else {
			scope = types.Ip
		}
	}

	durationStr := strings.TrimSpace(req.Duration)
	if durationStr == "" {
		durationStr = "4h"
	}
	if _, err := time.ParseDuration(durationStr); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("invalid duration %q (use e.g. 30m, 4h, 24h)", durationStr)})
		return
	}

	decType := strings.TrimSpace(req.Type)
	if decType == "" {
		decType = "ban"
	}

	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = fmt.Sprintf("manual '%s' from crowdsec-ui", decType)
	}

	if !req.BypassAllowlist && (strings.EqualFold(scope, types.Ip) || strings.EqualFold(scope, types.Range)) {
		allowlisted, allowReason, err := s.db.IsAllowlisted(ctx, value)
		if err == nil && allowlisted {
			c.JSON(http.StatusConflict, gin.H{
				"error":       fmt.Sprintf("%s is allowlisted (%s)", value, allowReason),
				"allowlisted": true,
				"reason":      allowReason,
			})
			return
		}
	}

	origin := types.CscliOrigin
	capacity := int32(0)
	leakSpeed := "0"
	eventsCount := int32(1)
	empty := ""
	simulated := false
	nowStr := time.Now().UTC().Format(time.RFC3339)

	dec := models.Decision{
		Duration: &durationStr,
		Scope:    &scope,
		Value:    &value,
		Type:     &decType,
		Scenario: &reason,
		Origin:   &origin,
		UUID:     uuid.NewString(),
	}

	src := &models.Source{
		Scope: &scope,
		Value: &value,
	}
	if strings.EqualFold(scope, types.Ip) {
		src.IP = value
	} else if strings.EqualFold(scope, types.Range) {
		src.Range = value
	}

	alertModel := &models.Alert{
		UUID:            uuid.NewString(),
		Capacity:        &capacity,
		Decisions:       []*models.Decision{&dec},
		Events:          []*models.Event{},
		EventsCount:     &eventsCount,
		Leakspeed:       &leakSpeed,
		Message:         &reason,
		Scenario:        &reason,
		ScenarioHash:    &empty,
		ScenarioVersion: &empty,
		Simulated:       &simulated,
		Source:          src,
		StartAt:         &nowStr,
		StopAt:          &nowStr,
		CreatedAt:       nowStr,
		Remediation:     true,
		Kind:            types.CscliAlertKind.String(),
	}

	if client, ok := s.newLAPIClient(ctx); ok {
		if ids, _, err := client.Alerts.Add(ctx, models.AddAlertsRequest{alertModel}); err == nil {
			c.JSON(http.StatusCreated, gin.H{"via": "lapi", "alert_ids": ids})
			return
		}
	}

	machineID := ""
	if s.cfg.API != nil && s.cfg.API.Client != nil && s.cfg.API.Client.Credentials != nil {
		machineID = s.cfg.API.Client.Credentials.Login
	}

	ids, err := s.db.CreateAlert(ctx, machineID, []*models.Alert{alertModel})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusCreated, gin.H{"via": "database", "alert_ids": ids})
}

func (s *Server) handleDeleteDecisionByID(c *gin.Context) {
	ctx := c.Request.Context()
	idStr := c.Param("id")
	decID, err := strconv.Atoi(idStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid decision id"})
		return
	}

	if client, ok := s.newLAPIClient(ctx); ok {
		if resp, _, apiErr := client.Decisions.DeleteOne(ctx, idStr); apiErr == nil {
			c.JSON(http.StatusOK, gin.H{"deleted": resp.NbDeleted, "via": "lapi"})
			return
		}
	}

	nbDeleted, _, err := s.db.ExpireDecisionByID(ctx, decID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"deleted": strconv.Itoa(nbDeleted), "via": "database"})
}

func (s *Server) handleDeleteDecisions(c *gin.Context) {
	ctx := c.Request.Context()
	query := c.Request.URL.Query()
	if len(query) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide at least one filter query parameter (ip, range, value, type, scenario)"})
		return
	}

	nbDeleted, _, err := s.db.ExpireDecisionsWithFilter(ctx, query)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"deleted": nbDeleted})
}
