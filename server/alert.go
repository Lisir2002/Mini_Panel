package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	agentv1 "cloudpanel/gen/agentv1"
)

type AlertRule struct {
	ID        int64   `json:"id"`
	Name      string  `json:"name"`
	HostID    string  `json:"host_id"`
	Metric    string  `json:"metric"` // cpu / mem / disk / site_down / site_slow / cert_expire
	Op        string  `json:"op"`     // gt / lt
	Threshold float64 `json:"threshold"`
	Duration  int     `json:"duration"` // 持续时间(秒)
	Channel   string  `json:"channel"`  // webhook / wecom / dingtalk
	Enabled   bool    `json:"enabled"`
	SiteID    string  `json:"site_id"` // 站点告警绑定的站点ID(可空)
}

type AlertEngine struct {
	store     *Store
	mu        sync.Mutex
	rules     []AlertRule
	streaks   map[int64]time.Time // ruleID -> 首次触发时间
	cooldowns map[int64]time.Time // ruleID -> 上次通知时间
	webhook   string
	client    *http.Client
}

func NewAlertEngine(store *Store, webhook string) *AlertEngine {
	e := &AlertEngine{
		store: store, streaks: map[int64]time.Time{}, cooldowns: map[int64]time.Time{},
		webhook: webhook, client: &http.Client{Timeout: 5 * time.Second},
	}
	e.Reload()
	return e
}

func (e *AlertEngine) Reload() {
	e.mu.Lock()
	defer e.mu.Unlock()
	rows, err := e.store.db.Query(`SELECT id,name,host_id,metric,op,threshold,duration,channel,enabled,COALESCE(site_id,'') FROM alert_rules`)
	if err != nil {
		return
	}
	defer rows.Close()
	list := []AlertRule{}
	for rows.Next() {
		var r AlertRule
		var enabled int
		rows.Scan(&r.ID, &r.Name, &r.HostID, &r.Metric, &r.Op, &r.Threshold, &r.Duration, &r.Channel, &enabled, &r.SiteID)
		r.Enabled = enabled == 1
		list = append(list, r)
	}
	e.rules = list
}

func metricValue(m *agentv1.MetricsBatch, name string) float64 {
	switch name {
	case "cpu":
		return m.CpuUsage
	case "mem":
		return m.MemUsage
	case "disk":
		return m.DiskUsage
	case "load1":
		return m.Load1
	}
	return 0
}

// Evaluate 在每次指标到达时调用，判断规则是否触发。
func (e *AlertEngine) Evaluate(hostID string, m *agentv1.MetricsBatch) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for _, r := range e.rules {
		if !r.Enabled || (r.HostID != "" && r.HostID != hostID) {
			continue
		}
		v := metricValue(m, r.Metric)
		hit := (r.Op == "gt" && v > r.Threshold) || (r.Op == "lt" && v < r.Threshold)
		if !hit {
			delete(e.streaks, r.ID)
			continue
		}
		first, ok := e.streaks[r.ID]
		if !ok {
			e.streaks[r.ID] = now
			continue
		}
		if now.Sub(first) < time.Duration(r.Duration)*time.Second {
			continue
		}
		// 冷却时间内不重复通知
		if last, ok := e.cooldowns[r.ID]; ok && now.Sub(last) < 5*time.Minute {
			continue
		}
		e.cooldowns[r.ID] = now
		msg := fmt.Sprintf("[%s] 主机 %s 指标 %s=%.1f 越过阈值 %.1f（持续 %d 秒）",
			r.Name, hostID, r.Metric, v, r.Threshold, r.Duration)
		go e.notify(r, hostID, msg)
	}
}

func (e *AlertEngine) notify(r AlertRule, hostID, msg string) {
	log.Printf("告警触发: %s", msg)
	e.store.db.Exec(`INSERT INTO alert_records(rule_id,host_id,level,message,created) VALUES(?,?,?,?,?)`,
		r.ID, hostID, "warning", msg, time.Now().Unix())
	e.pushWebhook(msg)
}

func (e *AlertEngine) AddRule(r AlertRule) error {
	_, err := e.store.db.Exec(`INSERT INTO alert_rules(name,host_id,metric,op,threshold,duration,channel,enabled,site_id)
		VALUES(?,?,?,?,?,?,?,?,?)`, r.Name, r.HostID, r.Metric, r.Op, r.Threshold, r.Duration, r.Channel, boolToInt(r.Enabled), r.SiteID)
	e.Reload()
	return err
}

// siteHealth 记录每个站点的连续异常次数与上次通知，用于站点告警的持续判定与冷却
type siteAlertState struct {
	failSince  time.Time
	lastNotify time.Time
	recovered  bool
}

var siteAlertMu sync.Mutex
var siteAlertStates = map[string]*siteAlertState{}

// EvaluateSite 站点探针结果入库后调用：判定站点不可用/超时/证书过期，并触发恢复通知。
func (e *AlertEngine) EvaluateSite(siteID, hostID, siteName string, healthy bool, latencyMs, certDays int) {
	e.mu.Lock()
	rules := append([]AlertRule{}, e.rules...)
	e.mu.Unlock()
	now := time.Now()
	siteAlertMu.Lock()
	defer siteAlertMu.Unlock()
	st := siteAlertStates[siteID]
	if st == nil {
		st = &siteAlertState{}
		siteAlertStates[siteID] = st
	}
	for _, r := range rules {
		if !r.Enabled || r.SiteID != siteID {
			continue
		}
		var hit bool
		var msg string
		switch r.Metric {
		case "site_down":
			if !healthy {
				hit = true
				msg = fmt.Sprintf("[%s] 站点 %s 不可用（HTTP 探测失败）", r.Name, siteName)
			}
		case "site_slow":
			if float64(latencyMs) > r.Threshold {
				hit = true
				msg = fmt.Sprintf("[%s] 站点 %s 响应缓慢 %dms > %.0fms", r.Name, siteName, latencyMs, r.Threshold)
			}
		case "cert_expire":
			if certDays >= 0 && float64(certDays) <= r.Threshold {
				hit = true
				msg = fmt.Sprintf("[%s] 站点 %s 证书仅剩 %d 天", r.Name, siteName, certDays)
			}
		}
		if !hit {
			continue
		}
		// 冷却
		if now.Sub(st.lastNotify) < 5*time.Minute {
			continue
		}
		st.lastNotify = now
		go e.notifySite(r, hostID, siteID, msg)
	}
	// 恢复通知：之前异常过、现在健康
	if healthy && st.failSince.After(time.Time{}) && !st.recovered {
		st.recovered = true
		msg := fmt.Sprintf("✅ 站点 %s 已恢复正常", siteName)
		go e.notifyRecovery(hostID, siteID, msg)
	}
	if !healthy {
		st.failSince = now
		st.recovered = false
	}
}

func (e *AlertEngine) notifySite(r AlertRule, hostID, siteID, msg string) {
	log.Printf("站点告警: %s", msg)
	e.store.db.Exec(`INSERT INTO alert_records(rule_id,host_id,level,message,created) VALUES(?,?,?,?,?)`,
		r.ID, hostID, "warning", msg, time.Now().Unix())
	e.pushWebhook(msg)
}

func (e *AlertEngine) notifyRecovery(hostID, siteID, msg string) {
	log.Printf("%s", msg)
	e.store.db.Exec(`INSERT INTO alert_records(rule_id,host_id,level,message,created) VALUES(?,?,?,?,?)`,
		0, hostID, "info", msg, time.Now().Unix())
	e.pushWebhook(msg)
}

// pushWebhook 通用 Webhook 推送（企微/钉钉/飞书文本格式兼容）
func (e *AlertEngine) pushWebhook(msg string) {
	if e.webhook == "" {
		return
	}
	payload := map[string]interface{}{"msgtype": "text", "text": map[string]string{"content": msg}}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequest("POST", e.webhook, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		log.Printf("Webhook 推送失败: %v", err)
		return
	}
	resp.Body.Close()
}

func (e *AlertEngine) DeleteRule(id int64) error {
	_, err := e.store.db.Exec(`DELETE FROM alert_rules WHERE id=?`, id)
	e.Reload()
	return err
}

func (e *AlertEngine) ToggleRule(id int64, enabled bool) error {
	_, err := e.store.db.Exec(`UPDATE alert_rules SET enabled=? WHERE id=?`, boolToInt(enabled), id)
	e.Reload()
	return err
}

func (e *AlertEngine) ListRules() ([]AlertRule, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rules, nil
}

func (e *AlertEngine) ListRecords(limit int) ([]map[string]interface{}, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := e.store.db.Query(`SELECT id,rule_id,host_id,level,message,created FROM alert_records ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var id, ruleID int64
		var hostID, level, message string
		var created int64
		rows.Scan(&id, &ruleID, &hostID, &level, &message, &created)
		out = append(out, map[string]interface{}{"id": id, "rule_id": ruleID, "host_id": hostID,
			"level": level, "message": message, "created": created})
	}
	return out, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
