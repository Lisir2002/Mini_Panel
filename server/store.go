package main

import (
	"database/sql"
	"fmt"
	"time"

	agentv1 "cloudpanel/gen/agentv1"

	_ "github.com/glebarez/go-sqlite"
)

type Store struct{ db *sql.DB }

func NewStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // sqlite 写串行
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS hosts (
			host_id TEXT PRIMARY KEY, hostname TEXT, os TEXT, arch TEXT, version TEXT,
			tags TEXT, status TEXT DEFAULT 'offline', last_seen INTEGER, first_seen INTEGER,
			ip TEXT)`,
		`CREATE TABLE IF NOT EXISTS metrics (
			id INTEGER PRIMARY KEY AUTOINCREMENT, host_id TEXT, ts INTEGER,
			cpu REAL, mem REAL, mem_used REAL, mem_total REAL, disk REAL,
			disk_used REAL, disk_total REAL, net_rx REAL, net_tx REAL,
			procs INTEGER, load1 REAL, uptime INTEGER)`,
		`CREATE INDEX IF NOT EXISTS idx_metrics_host_ts ON metrics(host_id, ts)`,
		`CREATE TABLE IF NOT EXISTS alert_rules (
			id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, host_id TEXT, metric TEXT,
			op TEXT, threshold REAL, duration INTEGER, channel TEXT, enabled INTEGER DEFAULT 1,
			site_id TEXT DEFAULT '')`,
		`CREATE TABLE IF NOT EXISTS alert_records (
			id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id INTEGER, host_id TEXT, level TEXT,
			message TEXT, created INTEGER, recovered INTEGER DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS audit_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, host_id TEXT, action TEXT,
			params TEXT, result TEXT, code INTEGER, operator TEXT)`,
		// —— 站点管理 ——
		`CREATE TABLE IF NOT EXISTS discovered_sites (
			id INTEGER PRIMARY KEY AUTOINCREMENT, host_id TEXT, kind TEXT, identity TEXT,
			name TEXT, domain TEXT, ports TEXT, root_path TEXT, detail TEXT,
			first_seen INTEGER, last_seen INTEGER, adopted INTEGER DEFAULT 0,
			UNIQUE(host_id, kind, identity))`,
		`CREATE TABLE IF NOT EXISTS sites (
			id TEXT PRIMARY KEY, host_id TEXT, name TEXT, kind TEXT, source TEXT,
			domain TEXT, ports TEXT, root_path TEXT, unit_name TEXT, container TEXT,
			config_path TEXT, probe_url TEXT, enabled INTEGER DEFAULT 1,
			created_at INTEGER, updated_at INTEGER)`,
		`CREATE INDEX IF NOT EXISTS idx_sites_host ON sites(host_id)`,
		`CREATE TABLE IF NOT EXISTS site_checks (
			id INTEGER PRIMARY KEY AUTOINCREMENT, site_id TEXT, ts INTEGER,
			http_code INTEGER, latency_ms INTEGER, healthy INTEGER,
			cert_days_left INTEGER, note TEXT)`,
		`CREATE INDEX IF NOT EXISTS idx_checks_site_ts ON site_checks(site_id, ts)`,
		`CREATE TABLE IF NOT EXISTS deployments (
			id INTEGER PRIMARY KEY AUTOINCREMENT, site_id TEXT, ts INTEGER,
			operator TEXT, filename TEXT, target_path TEXT, size INTEGER,
			result INTEGER, log TEXT, rolled_back INTEGER DEFAULT 0)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	// 兼容旧库：为已存在的 alert_rules 补 site_id 列
	s.db.Exec(`ALTER TABLE alert_rules ADD COLUMN site_id TEXT DEFAULT ''`)
	return nil
}

func (s *Store) UpsertHost(r *agentv1.RegisterRequest, ip string) error {
	now := time.Now().Unix()
	tags := ""
	if len(r.Tags) > 0 {
		tags = r.Tags[0]
		for _, t := range r.Tags[1:] {
			tags += "," + t
		}
	}
	_, err := s.db.Exec(`INSERT INTO hosts(host_id,hostname,os,arch,version,tags,status,last_seen,first_seen,ip)
		VALUES(?,?,?,?,?,?,'online',?,?,?)
		ON CONFLICT(host_id) DO UPDATE SET hostname=excluded.hostname, os=excluded.os,
		arch=excluded.arch, version=excluded.version, tags=excluded.tags,
		status='online', last_seen=excluded.last_seen, ip=excluded.ip`,
		r.HostId, r.Hostname, r.Os, r.Arch, r.Version, tags, now, now, ip)
	return err
}

func (s *Store) UpdateHeartbeat(hostID string) {
	s.db.Exec(`UPDATE hosts SET status='online', last_seen=? WHERE host_id=?`, time.Now().Unix(), hostID)
}

func (s *Store) MarkOfflineTimeouts(timeoutSec int64) {
	cutoff := time.Now().Unix() - timeoutSec
	s.db.Exec(`UPDATE hosts SET status='offline' WHERE status='online' AND last_seen < ?`, cutoff)
}

func (s *Store) InsertMetrics(hostID string, m *agentv1.MetricsBatch) error {
	_, err := s.db.Exec(`INSERT INTO metrics(host_id,ts,cpu,mem,mem_used,mem_total,disk,disk_used,disk_total,
		net_rx,net_tx,procs,load1,uptime) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		hostID, m.Timestamp, m.CpuUsage, m.MemUsage, m.MemUsed, m.MemTotal, m.DiskUsage,
		m.DiskUsed, m.DiskTotal, m.NetRxBytes, m.NetTxBytes, m.ProcessCount, m.Load1, m.Uptime)
	return err
}

// Downsample 删除超过 retainDays 天的原始指标数据（骨架级降采样：保留策略）。
func (s *Store) Downsample(retainDays int) {
	cutoff := time.Now().AddDate(0, 0, -retainDays).Unix()
	s.db.Exec(`DELETE FROM metrics WHERE ts < ?`, cutoff)
}

func (s *Store) ListHosts() ([]map[string]interface{}, error) {
	rows, err := s.db.Query(`SELECT host_id,hostname,os,arch,version,tags,status,last_seen,ip FROM hosts ORDER BY last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var id, name, os, arch, ver, tags, status, ip string
		var seen int64
		if err := rows.Scan(&id, &name, &os, &arch, &ver, &tags, &status, &seen, &ip); err != nil {
			continue
		}
		out = append(out, map[string]interface{}{
			"host_id": id, "hostname": name, "os": os, "arch": arch, "version": ver,
			"tags": tags, "status": status, "last_seen": seen, "ip": ip,
		})
	}
	return out, nil
}

func (s *Store) GetLatestMetrics(hostID string) (map[string]interface{}, error) {
	row := s.db.QueryRow(`SELECT ts,cpu,mem,disk,net_rx,net_tx,procs,load1,uptime
		FROM metrics WHERE host_id=? ORDER BY ts DESC LIMIT 1`, hostID)
	var ts int64
	var cpu, mem, disk, rx, tx, load1 float64
	var procs int
	var uptime int64
	if err := row.Scan(&ts, &cpu, &mem, &disk, &rx, &tx, &procs, &load1, &uptime); err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"ts": ts, "cpu": cpu, "mem": mem, "disk": disk, "net_rx": rx, "net_tx": tx,
		"procs": procs, "load1": load1, "uptime": uptime,
	}, nil
}

func (s *Store) GetMetrics(hostID string, since int64, limit int) ([]map[string]interface{}, error) {
	if limit <= 0 {
		limit = 120
	}
	rows, err := s.db.Query(`SELECT ts,cpu,mem,disk,net_rx,net_tx FROM metrics
		WHERE host_id=? AND ts>=? ORDER BY ts ASC LIMIT ?`, hostID, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var ts int64
		var cpu, mem, disk, rx, tx float64
		if err := rows.Scan(&ts, &cpu, &mem, &disk, &rx, &tx); err != nil {
			continue
		}
		out = append(out, map[string]interface{}{"ts": ts, "cpu": cpu, "mem": mem, "disk": disk, "net_rx": rx, "net_tx": tx})
	}
	return out, nil
}

func (s *Store) AddAudit(hostID, action, params, result string, code int32, operator string) {
	s.db.Exec(`INSERT INTO audit_logs(ts,host_id,action,params,result,code,operator)
		VALUES(?,?,?,?,?,?,?)`, time.Now().Unix(), hostID, action, params, result, code, operator)
}

func (s *Store) ListAudit(limit int) ([]map[string]interface{}, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT ts,host_id,action,params,result,code,operator FROM audit_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var ts int64
		var hostID, action, params, result, operator string
		var code int
		rows.Scan(&ts, &hostID, &action, &params, &result, &code, &operator)
		out = append(out, map[string]interface{}{"ts": ts, "host_id": hostID, "action": action,
			"params": params, "result": result, "code": code, "operator": operator})
	}
	return out, nil
}
