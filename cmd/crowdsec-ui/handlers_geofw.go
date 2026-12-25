package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func (s *Server) handleGetGeoFirewallStatus(c *gin.Context) {
	status := s.geoFW.Status(c.Request.Context(), c.ClientIP())
	c.JSON(http.StatusOK, status)
}

func (s *Server) handleEnableGeoFirewall(c *gin.Context) {
	var req struct {
		WanInterface    string `json:"wan_interface"`
		AutoAddClientIP *bool  `json:"auto_add_client_ip"`
	}
	_ = c.ShouldBindJSON(&req)

	autoAdd := true
	if req.AutoAddClientIP != nil {
		autoAdd = *req.AutoAddClientIP
	}

	status, err := s.geoFW.Enable(c.Request.Context(), req.WanInterface, c.ClientIP(), autoAdd)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, status)
}

func (s *Server) handleDisableGeoFirewall(c *gin.Context) {
	status, err := s.geoFW.Disable(c.Request.Context(), c.ClientIP())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, status)
}

func (s *Server) handleUpdateGeoFirewallCIDRs(c *gin.Context) {
	status, count, err := s.geoFW.UpdateCIDRs(c.Request.Context(), c.ClientIP())
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"updated_cidrs": count,
		"status":        status,
	})
}

func (s *Server) handleUpdateGeoFirewallConfig(c *gin.Context) {
	var req GeoFWConfigUpdateReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求参数"})
		return
	}

	status, err := s.geoFW.UpdateConfig(c.Request.Context(), req, c.ClientIP())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, status)
}

func (s *Server) handleAddGeoFirewallAllowlist(c *gin.Context) {
	var req struct {
		Values []string `json:"values"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || len(req.Values) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请提供至少一个 IPv4 地址或 CIDR"})
		return
	}

	status, added, err := s.geoFW.AddAllowlist(c.Request.Context(), req.Values, c.ClientIP())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"added":  added,
		"status": status,
	})
}

func (s *Server) handleRemoveGeoFirewallAllowlist(c *gin.Context) {
	var req struct {
		Values []string `json:"values"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || len(req.Values) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请提供至少一个要移除的 IPv4 地址或 CIDR"})
		return
	}

	status, removed, err := s.geoFW.RemoveAllowlist(c.Request.Context(), req.Values, c.ClientIP())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"removed": removed,
		"status":  status,
	})
}
