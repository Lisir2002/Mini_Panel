package main

import (
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

// SiteKind 四种站点类型
var siteKinds = map[string]bool{"static": true, "app": true, "docker": true, "classic": true}

// Site 统一站点模型
type Site struct {
	ID         string                 `json:"id"`
	HostID     string                 `json:"host_id"`
	Name       string                 `json:"name"`
	Kind       string                 `json:"kind"`
	Source     string                 `json:"source"`
	Domain     string                 `json:"domain"`
	Ports      string                 `json:"ports"`
	RootPath   string                 `json:"root_path"`
	UnitName   string                 `json:"unit_name"`
	Container  string                 `json:"container"`
	ConfigPath string                 `json:"config_path"`
	ProbeURL   string                 `json:"probe_url"`
	Enabled    bool                   `json:"enabled"`
	CreatedAt  int64                  `json:"created_at"`
	UpdatedAt  int64                  `json:"updated_at"`
	LastCheck  map[string]interface{} `json:"last_check,omitempty"`
}

// SiteManager 站点管理：元数据 CRUD + 发现候选 + 探针 + 部署。
type SiteManager struct {
	store  *Store
	cmd    *CommandDispatcher
	alerts *AlertEngine
}

func NewSiteManager(store *Store, cmd *CommandDispatcher, alerts *AlertEngine) *SiteManager {
	return &SiteManager{store: store, cmd: cmd, alerts: alerts}
}

func (m *SiteManager) listSites(hostID string) ([]Site, error) {
	rows, err := m.store.db.Query(`SELECT id,host_id,name,kind,source,domain,ports,root_path,unit_name,
		container,config_path,probe_url,enabled,created_at,updated_at FROM sites WHERE host_id=? ORDER BY name`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Site{}
	for rows.Next() {
		var s Site
		var enabled int
		if err := rows.Scan(&s.ID, &s.HostID, &s.Name, &s.Kind, &s.Source, &s.Domain, &s.Ports,
			&s.RootPath, &s.UnitName, &s.Container, &s.ConfigPath, &s.ProbeURL, &enabled, &s.CreatedAt, &s.UpdatedAt); err != nil {
			continue
		}
		s.Enabled = enabled == 1
		out = append(out, s)
	}
	return out, nil
}

func (m *SiteManager) getSite(id string) (Site, error) {
	var s Site
	var enabled int
	err := m.store.db.QueryRow(`SELECT id,host_id,name,kind,source,domain,ports,root_path,unit_name,
		container,config_path,probe_url,enabled,created_at,updated_at FROM sites WHERE id=?`, id).Scan(
		&s.ID, &s.HostID, &s.Name, &s.Kind, &s.Source, &s.Domain, &s.Ports, &s.RootPath,
		&s.UnitName, &s.Container, &s.ConfigPath, &s.ProbeURL, &enabled, &s.CreatedAt, &s.UpdatedAt)
	s.Enabled = enabled == 1
	return s, err
}

func (m *SiteManager) saveSite(s *Site) error {
	now := time.Now().Unix()
	if s.ID == "" {
		s.ID = fmt.Sprintf("site-%d", time.Now().UnixNano())
		s.CreatedAt = now
	}
	s.UpdatedAt = now
	if s.Source == "" {
		s.Source = "manual"
	}
	_, err := m.store.db.Exec(`INSERT INTO sites(id,host_id,name,kind,source,domain,ports,root_path,unit_name,
		container,config_path,probe_url,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name,kind=excluded.kind,domain=excluded.domain,
		ports=excluded.ports,root_path=excluded.root_path,unit_name=excluded.unit_name,
		container=excluded.container,config_path=excluded.config_path,probe_url=excluded.probe_url,
		enabled=excluded.enabled,updated_at=excluded.updated_at`,
		s.ID, s.HostID, s.Name, s.Kind, s.Source, s.Domain, s.Ports, s.RootPath, s.UnitName,
		s.Container, s.ConfigPath, s.ProbeURL, boolToInt(s.Enabled), s.CreatedAt, s.UpdatedAt)
	return err
}

func (m *SiteManager) deleteSite(id string) error {
	_, err := m.store.db.Exec(`DELETE FROM sites WHERE id=?`, id)
	m.store.db.Exec(`DELETE FROM site_checks WHERE site_id=?`, id)
	return err
}

// upsertDiscovered 把 Agent 上报的发现结果落候选表（去重 + 保留下线标记）
func (m *SiteManager) upsertDiscovered(hostID string, found []map[string]interface{}) error {
	now := time.Now().Unix()
	seen := map[string]bool{}
	for _, f := range found {
		kind := str(f["kind"])
		identity := str(f["identity"])
		if !siteKinds[kind] || identity == "" {
			continue
		}
		seen[kind+"|"+identity] = true
		raw, _ := json.Marshal(f)
		_, err := m.store.db.Exec(`INSERT INTO discovered_sites(host_id,kind,identity,name,domain,ports,root_path,detail,first_seen,last_seen)
			VALUES(?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(host_id,kind,identity) DO UPDATE SET name=excluded.name,domain=excluded.domain,
			ports=excluded.ports,root_path=excluded.root_path,detail=excluded.detail,last_seen=excluded.last_seen`,
			hostID, kind, identity, str(f["name"]), str(f["domain"]), str(f["ports"]), str(f["root_path"]), string(raw), now, now)
		if err != nil {
			log.Printf("发现候选入库失败: %v", err)
		}
	}
	// 本次没扫到的候选标记为下线（last_seen 不更新，前端据此判断）
	rows, _ := m.store.db.Query(`SELECT id,kind,identity,last_seen FROM discovered_sites WHERE host_id=? AND adopted=0`, hostID)
	type stale struct {
		id       int64
		key      string
		lastSeen int64
	}
	var toFail []stale
	for rows.Next() {
		var id int64
		var kind, identity string
		var lastSeen int64
		rows.Scan(&id, &kind, &identity, &lastSeen)
		if !seen[kind+"|"+identity] && now-lastSeen > 600 {
			toFail = append(toFail, stale{id, kind + "|" + identity, lastSeen})
		}
	}
	rows.Close()
	return nil
}

func (m *SiteManager) listDiscovered(hostID string) ([]map[string]interface{}, error) {
	rows, err := m.store.db.Query(`SELECT id,host_id,kind,identity,name,domain,ports,root_path,detail,first_seen,last_seen,adopted
		FROM discovered_sites WHERE host_id=? ORDER BY last_seen DESC`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	now := time.Now().Unix()
	for rows.Next() {
		var id, first, last int64
		var host, kind, identity, name, domain, ports, root, detail string
		var adopted int
		rows.Scan(&id, &host, &kind, &identity, &name, &domain, &ports, &root, &detail, &first, &last, &adopted)
		var detailObj interface{}
		json.Unmarshal([]byte(detail), &detailObj)
		out = append(out, map[string]interface{}{
			"id": id, "host_id": host, "kind": kind, "identity": identity, "name": name,
			"domain": domain, "ports": ports, "root_path": root, "detail": detailObj,
			"first_seen": first, "last_seen": last, "adopted": adopted == 1,
			"stale": now-last > 600,
		})
	}
	return out, nil
}

// adopt 纳管：从候选创建正式站点
func (m *SiteManager) adopt(hostID string, discID int64, patch map[string]interface{}) (Site, error) {
	var kind, identity, name, domain, ports, root, detail string
	err := m.store.db.QueryRow(`SELECT kind,identity,name,domain,ports,root_path,detail FROM discovered_sites WHERE id=? AND host_id=?`, discID, hostID).Scan(&kind, &identity, &name, &domain, &ports, &root, &detail)
	if err != nil {
		return Site{}, err
	}
	s := Site{HostID: hostID, Kind: kind, Name: name, Domain: domain, Ports: ports, RootPath: root, Source: "discovered", Enabled: true}
	// 用 patch 覆盖可编辑字段
	if v, ok := patch["name"].(string); ok && v != "" {
		s.Name = v
	}
	if v, ok := patch["domain"].(string); ok {
		s.Domain = v
	}
	if v, ok := patch["root_path"].(string); ok {
		s.RootPath = v
	}
	if v, ok := patch["unit_name"].(string); ok {
		s.UnitName = v
	}
	if v, ok := patch["container"].(string); ok {
		s.Container = v
	}
	if v, ok := patch["config_path"].(string); ok {
		s.ConfigPath = v
	}
	if v, ok := patch["probe_url"].(string); ok {
		s.ProbeURL = v
	}
	if s.Name == "" {
		s.Name = identity
	}
	if s.ProbeURL == "" && s.Domain != "" {
		s.ProbeURL = "http://" + s.Domain
	}
	// identity 落到对应定位字段
	switch kind {
	case "app", "classic":
		if s.UnitName == "" {
			s.UnitName = identity
		}
	case "docker":
		if s.Container == "" {
			s.Container = identity
		}
	}
	if err := m.saveSite(&s); err != nil {
		return Site{}, err
	}
	m.store.db.Exec(`UPDATE discovered_sites SET adopted=1 WHERE id=?`, discID)
	return s, nil
}

// probe 健康探针（Server 端主动发起，不依赖 Agent 所在网络）：HTTP 拨测 + 证书倒计时。
func (m *SiteManager) probe(s Site) (map[string]interface{}, error) {
	target := s.ProbeURL
	if target == "" {
		return map[string]interface{}{"http_code": 0, "latency_ms": 0, "healthy": false, "cert_days_left": -1, "note": "未配置探针地址"}, nil
	}
	// 防 SSRF：仅允许 http/https
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return map[string]interface{}{"http_code": 0, "healthy": false, "cert_days_left": -1, "note": "非法探针地址"}, nil
	}
	client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("重定向过多")
		}
		return nil
	}}
	start := time.Now()
	resp, err := client.Get(target)
	latency := time.Since(start).Milliseconds()
	result := map[string]interface{}{"latency_ms": latency}
	if err != nil {
		result["http_code"] = 0
		result["healthy"] = false
		result["cert_days_left"] = -1
		result["note"] = err.Error()
		return result, nil
	}
	defer resp.Body.Close()
	result["http_code"] = resp.StatusCode
	result["healthy"] = resp.StatusCode >= 200 && resp.StatusCode < 400
	// 证书倒计时：仅 HTTPS 站点检查；HTTP 站点显式标记 -1（前端据此隐藏证书信息）
	if u.Scheme == "https" {
		result["cert_days_left"] = certDaysLeft(u.Host)
	} else {
		result["cert_days_left"] = -1
	}
	return result, nil
}

func certDaysLeft(hostport string) int {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", net.JoinHostPort(host, "443"), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return -1
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return -1
	}
	days := int(time.Until(certs[0].NotAfter).Hours() / 24)
	return days
}

// runProbes 定时探针调度：每 60s 对所有 enabled 站点拨测并落库 + 触发站点告警。
func (m *SiteManager) runProbes() {
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	m.probeAll()
	for range t.C {
		m.probeAll()
	}
}

func (m *SiteManager) probeAll() {
	alerts := m.alerts
	rows, _ := m.store.db.Query(`SELECT id,host_id,name,kind,probe_url,domain,enabled FROM sites WHERE enabled=1`)
	type row struct {
		id, host, name, kind, probe, domain string
	}
	var list []row
	for rows.Next() {
		var r row
		var enabled int
		rows.Scan(&r.id, &r.host, &r.name, &r.kind, &r.probe, &r.domain, &enabled)
		list = append(list, r)
	}
	rows.Close()
	for _, r := range list {
		s, err := m.getSite(r.id)
		if err != nil {
			continue
		}
		res, _ := m.probe(s)
		code := toInt(res["http_code"])
		latency := toInt(res["latency_ms"])
		healthy := toBool(res["healthy"])
		certDays := toInt(res["cert_days_left"])
		note := str(res["note"])
		m.store.db.Exec(`INSERT INTO site_checks(site_id,ts,http_code,latency_ms,healthy,cert_days_left,note)
			VALUES(?,?,?,?,?,?,?)`, r.id, time.Now().Unix(), code, latency, boolToInt(healthy), certDays, note)
		if alerts != nil {
			alerts.EvaluateSite(r.id, r.host, r.name, healthy, latency, certDays)
		}
	}
}

func (m *SiteManager) listChecks(siteID string, limit int) ([]map[string]interface{}, error) {
	if limit <= 0 {
		limit = 120
	}
	rows, err := m.store.db.Query(`SELECT ts,http_code,latency_ms,healthy,cert_days_left,note FROM site_checks
		WHERE site_id=? ORDER BY ts DESC LIMIT ?`, siteID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var ts int64
		var code, latency, days, healthy int
		var note string
		rows.Scan(&ts, &code, &latency, &healthy, &days, &note)
		out = append(out, map[string]interface{}{"ts": ts, "http_code": code, "latency_ms": latency,
			"healthy": healthy == 1, "cert_days_left": days, "note": note})
	}
	return out, nil
}

func (m *SiteManager) listDeployments(siteID string, limit int) ([]map[string]interface{}, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := m.store.db.Query(`SELECT id,ts,operator,filename,target_path,size,result,log,rolled_back
		FROM deployments WHERE site_id=? ORDER BY id DESC LIMIT ?`, siteID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var id, ts int64
		var op, filename, target, log string
		var size, result, rolled int
		rows.Scan(&id, &ts, &op, &filename, &target, &size, &result, &log, &rolled)
		out = append(out, map[string]interface{}{"id": id, "ts": ts, "operator": op, "filename": filename,
			"target_path": target, "size": size, "result": result, "log": log, "rolled_back": rolled == 1})
	}
	return out, nil
}

// registerRoutes 注册站点 REST 路由
func (m *SiteManager) registerRoutes(api *gin.RouterGroup) {
	api.GET("/sites", func(c *gin.Context) {
		hostID := c.Query("host_id")
		list, err := m.listSites(hostID)
		if err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}
		// 附带每个站点的最新健康状态
		for i := range list {
			var healthy, code, days int
			var ts int64
			m.store.db.QueryRow(`SELECT healthy,http_code,cert_days_left,ts FROM site_checks WHERE site_id=? ORDER BY ts DESC LIMIT 1`, list[i].ID).Scan(&healthy, &code, &days, &ts)
			list[i].LastCheck = map[string]interface{}{"healthy": healthy == 1, "http_code": code, "cert_days_left": days, "ts": ts}
		}
		c.JSON(200, list)
	})
	api.POST("/sites", func(c *gin.Context) {
		var s Site
		if err := c.ShouldBindJSON(&s); err != nil {
			c.JSON(400, gin.H{"error": err.Error()})
			return
		}
		if !siteKinds[s.Kind] {
			c.JSON(400, gin.H{"error": "非法站点类型"})
			return
		}
		if s.HostID == "" || s.Name == "" {
			c.JSON(400, gin.H{"error": "缺少 host_id 或 name"})
			return
		}
		if err := m.saveSite(&s); err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}
		m.store.AddAudit(s.HostID, "site_create", s.Name, "ok", 0, "web")
		c.JSON(200, gin.H{"ok": true, "id": s.ID})
	})
	api.PUT("/sites/:id", func(c *gin.Context) {
		var s Site
		if err := c.ShouldBindJSON(&s); err != nil {
			c.JSON(400, gin.H{"error": err.Error()})
			return
		}
		s.ID = c.Param("id")
		old, err := m.getSite(s.ID)
		if err != nil {
			c.JSON(404, gin.H{"error": "站点不存在"})
			return
		}
		s.HostID = old.HostID
		s.CreatedAt = old.CreatedAt
		s.Source = old.Source
		if err := m.saveSite(&s); err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}
		m.store.AddAudit(s.HostID, "site_update", s.Name, "ok", 0, "web")
		c.JSON(200, gin.H{"ok": true})
	})
	api.DELETE("/sites/:id", func(c *gin.Context) {
		s, err := m.getSite(c.Param("id"))
		if err == nil {
			m.store.AddAudit(s.HostID, "site_delete", s.Name, "ok", 0, "web")
		}
		m.deleteSite(c.Param("id"))
		c.JSON(200, gin.H{"ok": true})
	})
	// 手动触发单次探测（立即返回探测结果并落库）
	api.POST("/sites/:id/probe", func(c *gin.Context) {
		s, err := m.getSite(c.Param("id"))
		if err != nil {
			c.JSON(404, gin.H{"error": "站点不存在"})
			return
		}
		res, _ := m.probe(s)
		code := toInt(res["http_code"])
		latency := toInt(res["latency_ms"])
		healthy := toBool(res["healthy"])
		certDays := toInt(res["cert_days_left"])
		note := str(res["note"])
		m.store.db.Exec(`INSERT INTO site_checks(site_id,ts,http_code,latency_ms,healthy,cert_days_left,note)
			VALUES(?,?,?,?,?,?,?)`, s.ID, time.Now().Unix(), code, latency, boolToInt(healthy), certDays, note)
		if m.alerts != nil {
			m.alerts.EvaluateSite(s.ID, s.HostID, s.Name, healthy, latency, certDays)
		}
		res["healthy"] = healthy
		c.JSON(200, gin.H{"ok": true, "result": res})
	})
	api.GET("/sites/:id/checks", func(c *gin.Context) {
		limit, _ := strconv.Atoi(c.Query("limit"))
		list, err := m.listChecks(c.Param("id"), limit)
		if err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}
		c.JSON(200, list)
	})
	api.GET("/sites/:id/deployments", func(c *gin.Context) {
		limit, _ := strconv.Atoi(c.Query("limit"))
		list, err := m.listDeployments(c.Param("id"), limit)
		if err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}
		c.JSON(200, list)
	})
	// 手动触发发现
	api.POST("/sites/discover", func(c *gin.Context) {
		hostID := c.Query("host_id")
		res, err := m.cmd.Dispatch(hostID, "site_discover", map[string]string{})
		if err != nil {
			c.JSON(200, gin.H{"ok": false, "message": err.Error()})
			return
		}
		var found []map[string]interface{}
		json.Unmarshal([]byte(res.Data), &found)
		if res.Code == 0 {
			m.upsertDiscovered(hostID, found)
		}
		c.JSON(200, gin.H{"ok": res.Code == 0, "message": res.Message, "count": len(found)})
	})
	api.GET("/sites/discovered", func(c *gin.Context) {
		hostID := c.Query("host_id")
		list, err := m.listDiscovered(hostID)
		if err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}
		c.JSON(200, list)
	})
	api.POST("/sites/discovered/:id/adopt", func(c *gin.Context) {
		id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
		hostID := c.Query("host_id")
		var patch map[string]interface{}
		c.ShouldBindJSON(&patch)
		s, err := m.adopt(hostID, id, patch)
		if err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}
		m.store.AddAudit(hostID, "site_adopt", s.Name, "ok", 0, "web")
		c.JSON(200, gin.H{"ok": true, "site": s})
	})
	api.DELETE("/sites/discovered/:id", func(c *gin.Context) {
		id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
		m.store.db.Exec(`DELETE FROM discovered_sites WHERE id=?`, id)
		c.JSON(200, gin.H{"ok": true})
	})
	// 运行时操作：启停/重载（走 Agent 命令）
	api.POST("/sites/:id/action", func(c *gin.Context) {
		s, err := m.getSite(c.Param("id"))
		if err != nil {
			c.JSON(404, gin.H{"error": "站点不存在"})
			return
		}
		var req struct {
			Op string `json:"op"`
		}
		c.ShouldBindJSON(&req)
		res, err := m.cmd.Dispatch(s.HostID, "site_action", map[string]string{"site_id": s.ID, "op": req.Op, "kind": s.Kind,
			"unit_name": s.UnitName, "container": s.Container, "root_path": s.RootPath, "config_path": s.ConfigPath})
		if err != nil {
			c.JSON(200, gin.H{"ok": false, "message": err.Error()})
			return
		}
		m.store.AddAudit(s.HostID, "site_action:"+req.Op, s.Name, res.Message, res.Code, "web")
		var data interface{}
		json.Unmarshal([]byte(res.Data), &data)
		c.JSON(200, gin.H{"ok": res.Code == 0, "message": res.Message, "data": data})
	})
	// 配置读取
	api.GET("/sites/:id/config", func(c *gin.Context) {
		s, err := m.getSite(c.Param("id"))
		if err != nil {
			c.JSON(404, gin.H{"error": "站点不存在"})
			return
		}
		if s.ConfigPath == "" {
			c.JSON(200, gin.H{"ok": false, "message": "该站点未配置配置文件路径"})
			return
		}
		res, err := m.cmd.Dispatch(s.HostID, "site_read_config", map[string]string{"path": s.ConfigPath})
		if err != nil {
			c.JSON(200, gin.H{"ok": false, "message": err.Error()})
			return
		}
		var data interface{}
		json.Unmarshal([]byte(res.Data), &data)
		c.JSON(200, gin.H{"ok": res.Code == 0, "message": res.Message, "data": data})
	})
	// 配置写入（Agent 侧自动备份）
	api.POST("/sites/:id/config", func(c *gin.Context) {
		s, err := m.getSite(c.Param("id"))
		if err != nil {
			c.JSON(404, gin.H{"error": "站点不存在"})
			return
		}
		var req struct {
			Content string `json:"content"`
		}
		c.ShouldBindJSON(&req)
		res, err := m.cmd.Dispatch(s.HostID, "site_write_config", map[string]string{"path": s.ConfigPath, "content": req.Content})
		if err != nil {
			c.JSON(200, gin.H{"ok": false, "message": err.Error()})
			return
		}
		m.store.AddAudit(s.HostID, "site_write_config", s.Name+":"+s.ConfigPath, res.Message, res.Code, "web")
		c.JSON(200, gin.H{"ok": res.Code == 0, "message": res.Message})
	})
	// 上传文件部署（base64 内容，避免 multipart 与 gRPC 混合的复杂度）
	api.POST("/sites/:id/upload", func(c *gin.Context) {
		s, err := m.getSite(c.Param("id"))
		if err != nil {
			c.JSON(404, gin.H{"error": "站点不存在"})
			return
		}
		var req struct {
			RelPath string `json:"rel_path"`
			Content string `json:"content_b64"`
			Reload  bool   `json:"reload"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(400, gin.H{"error": err.Error()})
			return
		}
		res, err := m.cmd.Dispatch(s.HostID, "site_upload", map[string]string{
			"root_path": s.RootPath, "rel_path": req.RelPath, "content_b64": req.Content,
			"reload": strconv.FormatBool(req.Reload), "kind": s.Kind, "unit_name": s.UnitName, "container": s.Container,
		})
		if err != nil {
			c.JSON(200, gin.H{"ok": false, "message": err.Error()})
			return
		}
		// 记录部署
		m.store.db.Exec(`INSERT INTO deployments(site_id,ts,operator,filename,target_path,size,result,log)
			VALUES(?,?,?,?,?,?,?,?)`, s.ID, time.Now().Unix(), "web", req.RelPath, req.RelPath,
			len(req.Content), boolToInt(res.Code == 0), res.Message)
		m.store.AddAudit(s.HostID, "site_upload", s.Name+":"+req.RelPath, res.Message, res.Code, "web")
		var data interface{}
		json.Unmarshal([]byte(res.Data), &data)
		c.JSON(200, gin.H{"ok": res.Code == 0, "message": res.Message, "data": data})
	})
	// 一键回滚：把 .bak 写回。Agent 侧 site_rollback 找最新 .bak 恢复
	api.POST("/sites/:id/rollback", func(c *gin.Context) {
		s, err := m.getSite(c.Param("id"))
		if err != nil {
			c.JSON(404, gin.H{"error": "站点不存在"})
			return
		}
		var req struct {
			TargetPath string `json:"target_path"`
		}
		c.ShouldBindJSON(&req)
		res, err := m.cmd.Dispatch(s.HostID, "site_rollback", map[string]string{
			"root_path": s.RootPath, "rel_path": req.TargetPath, "kind": s.Kind,
			"unit_name": s.UnitName, "container": s.Container,
		})
		if err != nil {
			c.JSON(200, gin.H{"ok": false, "message": err.Error()})
			return
		}
		m.store.AddAudit(s.HostID, "site_rollback", s.Name+":"+req.TargetPath, res.Message, res.Code, "web")
		m.store.db.Exec(`UPDATE deployments SET rolled_back=1 WHERE site_id=? AND filename=?`, s.ID, req.TargetPath)
		c.JSON(200, gin.H{"ok": res.Code == 0, "message": res.Message})
	})
}

// —— 小工具 ——
func str(v interface{}) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case json.Number:
		return x.String()
	}
	return fmt.Sprint(v)
}

func toInt(v interface{}) int {
	if v == nil {
		return 0
	}
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	}
	return 0
}

func toBool(v interface{}) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return toInt(v) == 1
}

var _ = sql.ErrNoRows
