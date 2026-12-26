package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"homenet-monitor/internal/model"
	"homenet-monitor/internal/reports"
	"homenet-monitor/internal/speedtest"
)

// --- Phase 3: Speedtest & Bufferbloat ---

func (s *Server) handleGetSpeedtestConfig(w http.ResponseWriter, r *http.Request) {
	if s.speedMgr == nil {
		writeErr(w, http.StatusServiceUnavailable, "测速模块未初始化")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":         s.speedMgr.GetConfig(),
		"tools":          s.speedMgr.DetectTools(),
		"today_usage_mb": s.speedMgr.TodayUsageMB(r.Context()),
		"active":         s.speedMgr.IsLoadTestActive(),
	})
}

func (s *Server) handleSaveSpeedtestConfig(w http.ResponseWriter, r *http.Request) {
	if s.speedMgr == nil {
		writeErr(w, http.StatusServiceUnavailable, "测速模块未初始化")
		return
	}
	var cfg model.SpeedtestConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "测速配置格式错误")
		return
	}
	saved, err := s.speedMgr.SaveConfig(r.Context(), cfg)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": saved, "saved": true})
}

func (s *Server) handleRunSpeedtest(w http.ResponseWriter, r *http.Request) {
	if s.speedMgr == nil {
		writeErr(w, http.StatusServiceUnavailable, "测速模块未初始化")
		return
	}
	var req speedtest.RunRequest
	_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
	if req.TriggerType == "" {
		if req.IsBufferbloat {
			req.TriggerType = "bufferbloat"
		} else {
			req.TriggerType = "manual"
		}
	}
	req.Force = true

	runCtx, cancel := context.WithTimeout(r.Context(), 75*time.Second)
	defer cancel()
	res, err := s.speedMgr.Run(runCtx, req)
	if err != nil && res.ID == 0 {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListSpeedtestResults(w http.ResponseWriter, r *http.Request) {
	fromMs, toMs, rng := parseTimeRange(r)
	if r.URL.Query().Get("range") == "" && r.URL.Query().Get("from") == "" {
		fromMs = 0
		toMs = 0
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 300 {
		limit = 100
	}
	list, err := s.st.ListSpeedtestResults(r.Context(), fromMs, toMs, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	todayMB := 0.0
	active := false
	if s.speedMgr != nil {
		todayMB = s.speedMgr.TodayUsageMB(r.Context())
		active = s.speedMgr.IsLoadTestActive()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"range":              rng,
		"results":            list,
		"morning_vs_evening": speedtest.MorningVsEveningComparison(list),
		"today_usage_mb":     todayMB,
		"active":             active,
	})
}

// --- Phase 3: SNMP Devices & Interfaces ---

func (s *Server) handleListSNMPDevices(w http.ResponseWriter, r *http.Request) {
	if s.snmpCol == nil {
		writeJSON(w, http.StatusOK, map[string]any{"devices": []any{}})
		return
	}
	devs, err := s.snmpCol.ListDevicesMasked(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type devView struct {
		model.SNMPDevice
		LatestSample *model.SNMPDeviceSample     `json:"latest_sample"`
		Interfaces   []model.SNMPInterfaceSample `json:"interfaces"`
	}
	out := make([]devView, 0, len(devs))
	for _, d := range devs {
		smp, _ := s.st.LatestSNMPDeviceSample(r.Context(), d.ID)
		ifaces, _ := s.st.LatestSNMPInterfaces(r.Context(), d.ID)
		out = append(out, devView{
			SNMPDevice:   d,
			LatestSample: smp,
			Interfaces:   ifaces,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

func (s *Server) handleSaveSNMPDevice(w http.ResponseWriter, r *http.Request) {
	if s.snmpCol == nil {
		writeErr(w, http.StatusServiceUnavailable, "SNMP 模块未初始化")
		return
	}
	var d model.SNMPDevice
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&d); err != nil {
		writeErr(w, http.StatusBadRequest, "SNMP 设备配置格式错误")
		return
	}
	if idStr := chi.URLParam(r, "id"); idStr != "" {
		if id, err := strconv.ParseInt(idStr, 10, 64); err == nil && id > 0 {
			d.ID = id
		}
	}
	if err := s.snmpCol.SaveDevice(r.Context(), &d); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": d.ID, "saved": true})
}

func (s *Server) handleDeleteSNMPDevice(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效设备 ID")
		return
	}
	if err := s.st.DeleteSNMPDevice(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleTestSNMPDevice(w http.ResponseWriter, r *http.Request) {
	if s.snmpCol == nil {
		writeErr(w, http.StatusServiceUnavailable, "SNMP 模块未初始化")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效设备 ID")
		return
	}
	pCtx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	sample, ifaces, err := s.snmpCol.TestDevice(pCtx, id)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"sample":     sample,
		"interfaces": ifaces,
	})
}

func (s *Server) handleSNMPMetrics(w http.ResponseWriter, r *http.Request) {
	fromMs, toMs, rng := parseTimeRange(r)
	devID, _ := strconv.ParseInt(r.URL.Query().Get("device_id"), 10, 64)
	role := strings.TrimSpace(r.URL.Query().Get("role"))
	if role == "" {
		role = "wan"
	}
	devSamples, _ := s.st.QuerySNMPDeviceSamples(r.Context(), devID, fromMs, toMs, 500)
	ifSamples, _ := s.st.QuerySNMPInterfaceSamples(r.Context(), devID, role, fromMs, toMs, 1500)
	writeJSON(w, http.StatusOK, map[string]any{
		"range":      rng,
		"device":     devSamples,
		"interfaces": ifSamples,
	})
}

// --- Phase 3: Public IP & CGNAT ---

func (s *Server) handleGetPublicIPStatus(w http.ResponseWriter, r *http.Request) {
	if s.pubIPMon == nil {
		writeErr(w, http.StatusServiceUnavailable, "公网 IP 模块未初始化")
		return
	}
	latest, _ := s.st.LatestPublicIPRecord(r.Context())
	history, _ := s.st.ListPublicIPHistory(r.Context(), 50)
	writeJSON(w, http.StatusOK, map[string]any{
		"config":         s.pubIPMon.GetConfig(),
		"latest":         latest,
		"history":        history,
		"privacy_notice": "公网 IP 检测仅向下方您明确配置并启用的外部查询服务发起 HTTP GET 请求以获取出口公网地址，不上传任何内网拓扑或监测数据；您可随时关闭此功能。",
	})
}

func (s *Server) handleSavePublicIPConfig(w http.ResponseWriter, r *http.Request) {
	if s.pubIPMon == nil {
		writeErr(w, http.StatusServiceUnavailable, "公网 IP 模块未初始化")
		return
	}
	var cfg model.PublicIPConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "配置格式错误")
		return
	}
	saved, err := s.pubIPMon.SaveConfig(r.Context(), cfg)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": saved, "saved": true})
}

func (s *Server) handleCheckPublicIP(w http.ResponseWriter, r *http.Request) {
	if s.pubIPMon == nil {
		writeErr(w, http.StatusServiceUnavailable, "公网 IP 模块未初始化")
		return
	}
	cCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	rec, err := s.pubIPMon.CheckNow(cCtx)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// --- Phase 3: Periodic Quality Reports & ISP Ticket Reports ---

func (s *Server) handleListQualityReports(w http.ResponseWriter, r *http.Request) {
	rType := strings.TrimSpace(r.URL.Query().Get("type"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	list, err := s.st.ListQualityReports(r.Context(), rType, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": list})
}

func (s *Server) handleGenerateQualityReport(w http.ResponseWriter, r *http.Request) {
	if s.repGen == nil {
		writeErr(w, http.StatusServiceUnavailable, "报告引擎未初始化")
		return
	}
	var body struct {
		ReportType string `json:"report_type"` // daily, weekly, monthly, isp_ticket
		FromMs     int64  `json:"from_ms"`
		ToMs       int64  `json:"to_ms"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body)
	if body.ReportType == "" {
		body.ReportType = "daily"
	}
	switch body.ReportType {
	case "daily", "weekly", "monthly", "isp_ticket":
	default:
		writeErr(w, http.StatusBadRequest, "不支持的报告类型，仅支持 daily / weekly / monthly / isp_ticket")
		return
	}
	rep, err := s.repGen.Generate(r.Context(), body.ReportType, body.FromMs, body.ToMs, true)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleGetQualityReport(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效报告 ID")
		return
	}
	rep, err := s.st.GetQualityReport(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rep == nil {
		writeErr(w, http.StatusNotFound, "报告不存在")
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleExportQualityReport(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效报告 ID")
		return
	}
	rep, err := s.st.GetQualityReport(r.Context(), id)
	if err != nil || rep == nil {
		writeErr(w, http.StatusNotFound, "报告不存在")
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "html"
	}
	mask := r.URL.Query().Get("mask") != "false"

	switch format {
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.html"`, rep.ReportCode))
		_, _ = w.Write([]byte(reports.RenderHTML(*rep, mask)))
	case "pdf":
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.pdf"`, rep.ReportCode))
		_, _ = w.Write(reports.RenderPDF(*rep, mask))
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.csv"`, rep.ReportCode))
		_, _ = w.Write([]byte(reports.RenderCSV(*rep, mask)))
	default:
		writeErr(w, http.StatusBadRequest, "不支持的导出格式，仅支持 html / pdf / csv")
	}
}
