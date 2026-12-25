package main

import (
	"cmp"
	"net/http"
	"runtime"
	"slices"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/crowdsecurity/go-cs-lib/version"

	"github.com/crowdsecurity/crowdsec/pkg/cwhub"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/alert"
	"github.com/crowdsecurity/crowdsec/pkg/database/ent/decision"
)

type timelineBucket struct {
	Bucket string `json:"bucket"`
	Count  int    `json:"count"`
}

type kvStat struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

func (s *Server) handleOverview(c *gin.Context) {
	ctx := c.Request.Context()
	now := time.Now().UTC()

	activeDecisions, err := s.db.Ent.Decision.Query().
		Where(decision.UntilGT(now)).
		Count(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	totalAlerts, err := s.db.Ent.Alert.Query().Count(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	since24h := now.Add(-24 * time.Hour)
	alerts24hList, err := s.db.Ent.Alert.Query().
		Where(alert.CreatedAtGTE(since24h)).
		Order(ent.Asc(alert.FieldCreatedAt)).
		All(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// Build 24 hourly buckets ending at current UTC hour.
	curHour := now.Truncate(time.Hour)
	hourlyMap := make(map[string]int, 24)
	hourlyOrder := make([]string, 0, 24)
	for i := 23; i >= 0; i-- {
		label := curHour.Add(-time.Duration(i) * time.Hour).Format("15:00")
		hourlyMap[label] = 0
		hourlyOrder = append(hourlyOrder, label)
	}

	countryCounts := make(map[string]int)
	for _, a := range alerts24hList {
		lbl := a.CreatedAt.UTC().Truncate(time.Hour).Format("15:00")
		if _, ok := hourlyMap[lbl]; ok {
			hourlyMap[lbl]++
		}
		cn := a.SourceCountry
		if cn == "" {
			cn = "Unknown"
		}
		countryCounts[cn]++
	}

	// If no 24h country data, aggregate from most recent 200 alerts so historical setups show countries.
	if len(countryCounts) == 0 && totalAlerts > 0 {
		recentAlerts, recentErr := s.db.Ent.Alert.Query().
			Order(ent.Desc(alert.FieldCreatedAt)).
			Limit(200).
			All(ctx)
		if recentErr == nil {
			for _, a := range recentAlerts {
				cn := a.SourceCountry
				if cn == "" {
					cn = "Unknown"
				}
				countryCounts[cn]++
			}
		}
	}

	timeline := make([]timelineBucket, 0, len(hourlyOrder))
	for _, lbl := range hourlyOrder {
		timeline = append(timeline, timelineBucket{Bucket: lbl, Count: hourlyMap[lbl]})
	}

	byScenarioRaw, _ := s.db.QueryDecisionCountByScenario(ctx)
	scenarioAgg := make(map[string]int)
	typeAgg := make(map[string]int)
	originAgg := make(map[string]int)
	for _, row := range byScenarioRaw {
		scen := row.Scenario
		if scen == "" {
			scen = "manual/other"
		}
		scenarioAgg[scen] += row.Count
		if row.Type != "" {
			typeAgg[row.Type] += row.Count
		}
		if row.Origin != "" {
			originAgg[row.Origin] += row.Count
		}
	}

	bouncers, _ := s.db.ListBouncers(ctx)
	activeBouncers := 0
	for _, b := range bouncers {
		if !b.Revoked {
			activeBouncers++
		}
	}

	machines, _ := s.db.ListMachines(ctx)
	validatedMachines := 0
	onlineMachines := 0
	for _, m := range machines {
		if m.IsValidated {
			validatedMachines++
		}
		if m.LastHeartbeat != nil && now.Sub(*m.LastHeartbeat) <= 2*time.Minute {
			onlineMachines++
		}
	}

	allowlists, _ := s.db.ListAllowLists(ctx, false)

	installedHubCount := 0
	upgradableHubCount := 0
	if hub, hubErr := s.loadHub(); hubErr == nil {
		for _, itemType := range cwhub.ItemTypes {
			for _, it := range hub.GetInstalledByType(itemType, true) {
				installedHubCount++
				if !it.State.UpToDate && !it.State.IsLocal() {
					upgradableHubCount++
				}
			}
		}
	}

	lapiURL, lapiOnline := s.lapiStatus(ctx)
	capiConfigured := s.cfg.API != nil &&
		s.cfg.API.Server != nil &&
		s.cfg.API.Server.OnlineClient != nil &&
		s.cfg.API.Server.OnlineClient.Credentials != nil &&
		s.cfg.API.Server.OnlineClient.Credentials.Login != ""

	globalSim := false
	if s.cfg.Cscli != nil {
		globalSim = s.cfg.Cscli.SimulationConfig.Simulation
	}

	ver := version.String()
	if ver == "" {
		ver = "dev"
	}

	c.JSON(http.StatusOK, gin.H{
		"engine": gin.H{
			"version":           ver,
			"os":                runtime.GOOS,
			"arch":              runtime.GOARCH,
			"db_type":           s.cfg.DbConfig.Type,
			"config_file":       s.cfg.FilePath,
			"lapi_url":          lapiURL,
			"lapi_online":       lapiOnline,
			"capi_enrolled":     capiConfigured,
			"global_simulation": globalSim,
		},
		"kpis": gin.H{
			"active_decisions":    activeDecisions,
			"total_alerts":        totalAlerts,
			"alerts_24h":          len(alerts24hList),
			"bouncers_total":      len(bouncers),
			"bouncers_active":     activeBouncers,
			"machines_total":      len(machines),
			"machines_validated":  validatedMachines,
			"machines_online":     onlineMachines,
			"allowlists_total":    len(allowlists),
			"hub_installed":       installedHubCount,
			"hub_upgrades":        upgradableHubCount,
		},
		"timeline_24h":     timeline,
		"top_scenarios":    mapToSortedStats(scenarioAgg, 8),
		"decisions_by_type": mapToSortedStats(typeAgg, 8),
		"decisions_by_origin": mapToSortedStats(originAgg, 8),
		"top_countries":    mapToSortedStats(countryCounts, 8),
		"geo_firewall":     s.geoFW.Summary(ctx),
	})
}

func mapToSortedStats(m map[string]int, limit int) []kvStat {
	out := make([]kvStat, 0, len(m))
	for k, v := range m {
		out = append(out, kvStat{Name: k, Count: v})
	}
	slices.SortFunc(out, func(a, b kvStat) int {
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
