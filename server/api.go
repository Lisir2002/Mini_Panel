package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	agentv1 "cloudpanel/gen/agentv1"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

var (
	wsMu      sync.Mutex
	wsClients = map[*websocket.Conn]bool{}
	upgrader  = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
)

func broadcastMetric(hostID string, m *agentv1.MetricsBatch) {
	msg, _ := json.Marshal(map[string]interface{}{
		"type": "metric", "host_id": hostID,
		"cpu": m.CpuUsage, "mem": m.MemUsage, "disk": m.DiskUsage,
		"net_rx": m.NetRxBytes, "net_tx": m.NetTxBytes, "ts": m.Timestamp,
	})
	wsMu.Lock()
	defer wsMu.Unlock()
	for c := range wsClients {
		if err := c.WriteMessage(websocket.TextMessage, msg); err != nil {
			delete(wsClients, c)
			c.Close()
		}
	}
}

func contentTypeOf(name string) string {
	switch filepath.Ext(name) {
	case ".js":
		return "application/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".html":
		return "text/html; charset=utf-8"
	case ".json":
		return "application/json; charset=utf-8"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	default:
		return "application/octet-stream"
	}
}

func newRouter(store *Store, alerts *AlertEngine, cmd *CommandDispatcher, webDir string, auth *Auth, sites *SiteManager) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())

	// 登录鉴权：注册登录/登出/会话/登录页路由，并全局保护
	auth.registerRoutes(r)
	r.Use(auth.Middleware())

	api := r.Group("/api")
	{
		// 站点管理路由
		sites.registerRoutes(api)

		api.GET("/overview", func(c *gin.Context) {
			hosts, _ := store.ListHosts()
			online := 0
			for _, h := range hosts {
				if h["status"] == "online" {
					online++
				}
			}
			c.JSON(200, gin.H{"total": len(hosts), "online": online, "hosts": hosts})
		})

		api.GET("/hosts", func(c *gin.Context) {
			hosts, err := store.ListHosts()
			if err != nil {
				c.JSON(500, gin.H{"error": err.Error()})
				return
			}
			c.JSON(200, hosts)
		})

		api.GET("/hosts/:id/metrics", func(c *gin.Context) {
			id := c.Param("id")
			since, _ := strconv.ParseInt(c.Query("since"), 10, 64)
			limit, _ := strconv.Atoi(c.Query("limit"))
			if since == 0 {
				since = time.Now().Add(-30 * time.Minute).Unix()
			}
			data, err := store.GetMetrics(id, since, limit)
			if err != nil {
				c.JSON(500, gin.H{"error": err.Error()})
				return
			}
			c.JSON(200, data)
		})

		// 通用指令下发：action + params
		api.POST("/hosts/:id/command", func(c *gin.Context) {
			id := c.Param("id")
			var req struct {
				Action string            `json:"action"`
				Params map[string]string `json:"params"`
			}
			if err := c.ShouldBindJSON(&req); err != nil {
				c.JSON(400, gin.H{"error": err.Error()})
				return
			}
			store.AddAudit(id, req.Action, fmt.Sprintf("%v", req.Params), "", 0, "web")
			res, err := cmd.Dispatch(id, req.Action, req.Params)
			if err != nil {
				c.JSON(200, gin.H{"ok": false, "code": -1, "message": err.Error(), "data": ""})
				return
			}
			var data interface{}
			json.Unmarshal([]byte(res.Data), &data)
			c.JSON(200, gin.H{"ok": res.Code == 0, "code": res.Code,
				"message": res.Message, "data": data})
		})

		api.GET("/audit", func(c *gin.Context) {
			limit, _ := strconv.Atoi(c.Query("limit"))
			data, err := store.ListAudit(limit)
			if err != nil {
				c.JSON(500, gin.H{"error": err.Error()})
				return
			}
			c.JSON(200, data)
		})

		// 告警规则
		api.GET("/alerts/rules", func(c *gin.Context) {
			rules, _ := alerts.ListRules()
			c.JSON(200, rules)
		})
		api.POST("/alerts/rules", func(c *gin.Context) {
			var r AlertRule
			if err := c.ShouldBindJSON(&r); err != nil {
				c.JSON(400, gin.H{"error": err.Error()})
				return
			}
			if err := alerts.AddRule(r); err != nil {
				c.JSON(500, gin.H{"error": err.Error()})
				return
			}
			c.JSON(200, gin.H{"ok": true})
		})
		api.DELETE("/alerts/rules/:id", func(c *gin.Context) {
			id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
			alerts.DeleteRule(id)
			c.JSON(200, gin.H{"ok": true})
		})
		api.POST("/alerts/rules/:id/toggle", func(c *gin.Context) {
			id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
			var req struct {
				Enabled bool `json:"enabled"`
			}
			c.ShouldBindJSON(&req)
			alerts.ToggleRule(id, req.Enabled)
			c.JSON(200, gin.H{"ok": true})
		})
		api.GET("/alerts/records", func(c *gin.Context) {
			limit, _ := strconv.Atoi(c.Query("limit"))
			data, err := alerts.ListRecords(limit)
			if err != nil {
				c.JSON(500, gin.H{"error": err.Error()})
				return
			}
			c.JSON(200, data)
		})

		// WebSocket 实时推送
		api.GET("/ws", func(c *gin.Context) {
			conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
			if err != nil {
				return
			}
			wsMu.Lock()
			wsClients[conn] = true
			wsMu.Unlock()
			defer func() {
				wsMu.Lock()
				delete(wsClients, conn)
				wsMu.Unlock()
				conn.Close()
			}()
			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					break
				}
			}
		})
	}

	// 静态前端：优先发送构建时预压缩的 .gz 文件，显式 Content-Length 避免 chunked 卡顿
	r.Use(func(c *gin.Context) {
		p := c.Request.URL.Path
		if strings.HasPrefix(p, "/assets/") {
			c.Header("Cache-Control", "public, max-age=31536000, immutable")
		} else if p == "/" || !strings.Contains(p, ".") {
			c.Header("Cache-Control", "no-cache, no-store, must-revalidate")
		}
		c.Next()
	})
	r.Match([]string{http.MethodGet, http.MethodHead}, "/assets/*filepath", func(c *gin.Context) {
		rel := strings.TrimPrefix(c.Param("filepath"), "/")
		// 防目录穿越
		clean := filepath.Clean(rel)
		if clean != rel || strings.HasPrefix(clean, "..") || strings.Contains(rel, "\\") {
			c.Status(http.StatusNotFound)
			return
		}
		full := filepath.Join(webDir, "assets", rel)
		acceptGzip := strings.Contains(c.GetHeader("Accept-Encoding"), "gzip")
		isHead := c.Request.Method == http.MethodHead
		// 预压缩文件存在则直接发送，带准确长度
		if acceptGzip {
			if data, err := os.ReadFile(full + ".gz"); err == nil {
				c.Header("Content-Encoding", "gzip")
				c.Header("Vary", "Accept-Encoding")
				c.Header("Content-Type", contentTypeOf(rel))
				c.Header("Content-Length", strconv.Itoa(len(data)))
				c.Status(http.StatusOK)
				if !isHead {
					c.Writer.Write(data)
				}
				return
			}
		}
		// 回退：原始文件（ rar 情况也带准确长度）
		if data, err := os.ReadFile(full); err == nil {
			c.Header("Content-Type", contentTypeOf(rel))
			c.Header("Content-Length", strconv.Itoa(len(data)))
			c.Status(http.StatusOK)
			if !isHead {
				c.Writer.Write(data)
			}
			return
		}
		// 带扩展名的资源缺失必须返回 404，绝不回退 index.html（否则浏览器把 HTML 当 JS 解析导致白屏）
		c.Status(http.StatusNotFound)
	})
	r.NoRoute(func(c *gin.Context) {
		if ext := filepath.Ext(c.Request.URL.Path); ext != "" {
			c.Status(http.StatusNotFound)
			return
		}
		// 首页服务端直出首屏，浏览器一次请求即可见服务器卡片
		if c.Request.URL.Path == "/" {
			if page, err := renderHomePage(store, webDir); err == nil {
				c.Header("Content-Type", "text/html; charset=utf-8")
				c.Status(http.StatusOK)
				c.Writer.Write([]byte(page))
				return
			}
		}
		c.File(webDir + "/index.html")
	})
	return r
}
