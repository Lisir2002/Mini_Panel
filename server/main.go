package main

import (
	"flag"
	"log"
	"net/http"
	"sync/atomic"
	"time"
)

var (
	grpcAddr   = flag.String("grpc", "0.0.0.0:9090", "gRPC mTLS 监听地址")
	httpAddr   = flag.String("http", "0.0.0.0:8080", "HTTP/API 监听地址")
	dbPath     = flag.String("db", "data/cloudpanel.db", "SQLite 数据库路径")
	webDir     = flag.String("web", "web/dist", "前端静态目录")
	grpcCert   = flag.String("cert", "certs/server.crt", "Server 证书")
	grpcKey    = flag.String("key", "certs/server.key", "Server 私钥")
	grpcCA     = flag.String("ca", "certs/ca.crt", "CA 根证书")
	webhook    = flag.String("webhook", "", "告警 Webhook 地址(可选)")
	retainDays = flag.Int("retain", 15, "指标保留天数")
	password   = flag.String("password", "", "面板登录密码(留空则不启用鉴权)")
	workerID   atomic.Int64
)

func main() {
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Println("CloudPanel Server v0.1.0 启动")

	store, err := NewStore(*dbPath)
	if err != nil {
		log.Fatalf("数据库初始化失败: %v", err)
	}
	alerts := NewAlertEngine(store, *webhook)
	cmd := NewCommandDispatcher()
	auth := NewAuth(*password)
	sites := NewSiteManager(store, cmd, alerts)
	if auth.Enabled() {
		log.Println("登录鉴权已启用")
	} else {
		log.Println("警告: 未设置 -password，面板无鉴权，请勿公网裸奔")
	}

	// gRPC 服务（后台）
	go func() {
		if err := startGRPCServer(*grpcAddr, store, alerts, cmd); err != nil {
			log.Fatalf("gRPC 服务启动失败: %v", err)
		}
	}()

	// 后台维护任务：离线检测 + 指标清理
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for range t.C {
			store.MarkOfflineTimeouts(45)
		}
	}()
	go func() {
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for range t.C {
			store.Downsample(*retainDays)
		}
	}()

	// 站点健康探针调度（后台，每 60s）
	go sites.runProbes()

	// HTTP / API / WebSocket
	router := newRouter(store, alerts, cmd, *webDir, auth, sites)
	log.Printf("HTTP 服务监听 %s", *httpAddr)
	srv := &http.Server{
		Addr:              *httpAddr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("HTTP 服务退出: %v", err)
	}
}
