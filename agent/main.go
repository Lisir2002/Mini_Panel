package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	agentv1 "cloudpanel/gen/agentv1"

	"github.com/shirou/gopsutil/v3/host"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

var (
	serverAddr  = flag.String("server", "127.0.0.1:9090", "Server gRPC 地址")
	hostID      = flag.String("host-id", "", "主机唯一ID(须与证书CN一致)，留空自动生成")
	certFile    = flag.String("cert", "certs/agent.crt", "Agent 证书")
	keyFile     = flag.String("key", "certs/agent.key", "Agent 私钥")
	caFile      = flag.String("ca", "certs/ca.crt", "CA 根证书")
	interval    = flag.Int("interval", 5, "指标上报间隔(秒)")
	allowedRoot = flag.String("roots", "/etc,/var/log,/home,/root,/opt,/tmp", "文件操作白名单根目录(逗号分隔)")
	version     = "0.1.0"
)

func main() {
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Printf("CloudPanel Agent v%s 启动", version)

	if *hostID == "" {
		if h, err := host.Info(); err == nil && h.HostID != "" {
			*hostID = h.HostID
		} else {
			hostname, _ := os.Hostname()
			*hostID = "host-" + hostname
		}
	}
	log.Printf("HostID: %s, Server: %s", *hostID, *serverAddr)

	tlsCfg, err := buildTLSConfig()
	if err != nil {
		log.Fatalf("TLS 配置失败: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sigCh; log.Println("收到退出信号"); cancel() }()

	for {
		if ctx.Err() != nil {
			return
		}
		if err := run(ctx, tlsCfg); err != nil && ctx.Err() == nil {
			log.Printf("连接断开: %v，3秒后重连...", err)
			time.Sleep(3 * time.Second)
		}
	}
}

func buildTLSConfig() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		return nil, fmt.Errorf("加载 Agent 证书失败: %w", err)
	}
	caPEM, err := os.ReadFile(*caFile)
	if err != nil {
		return nil, fmt.Errorf("读取 CA 失败: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("CA 证书解析失败")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		MinVersion:   tls.VersionTLS13,
		ServerName:   "cloudpanel-server",
	}, nil
}

func run(ctx context.Context, tlsCfg *tls.Config) error {
	creds := credentials.NewTLS(tlsCfg)
	conn, err := grpc.DialContext(ctx, *serverAddr,
		grpc.WithTransportCredentials(creds),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 20 * time.Second, Timeout: 10 * time.Second}),
		grpc.WithBlock(),
	)
	if err != nil {
		return fmt.Errorf("连接 Server 失败: %w", err)
	}
	defer conn.Close()

	client := agentv1.NewAgentServiceClient(conn)
	stream, err := client.Channel(ctx)
	if err != nil {
		return fmt.Errorf("打开流失败: %w", err)
	}

	collector := NewCollector()
	executor := &Executor{allowedRoots: splitRoots(*allowedRoot)}
	var sendMu sync.Mutex
	send := func(e *agentv1.Envelope) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(e)
	}

	// 注册
	hostname, _ := os.Hostname()
	osName, arch := "unknown", "unknown"
	if h, err := host.Info(); err == nil {
		osName = h.OS + " " + h.PlatformVersion
		arch = h.KernelArch
	}
	reg := &agentv1.Envelope{
		HostId: *hostID,
		Kind:   agentv1.Envelope_REGISTER,
		Payload: &agentv1.Envelope_Register{Register: &agentv1.RegisterRequest{
			HostId: *hostID, Hostname: hostname, Os: osName, Arch: arch,
			Version: version, Tags: []string{},
		}},
	}
	if err := send(reg); err != nil {
		return fmt.Errorf("注册失败: %w", err)
	}
	log.Println("已注册到 Server")

	// 收指令协程
	recvDone := make(chan error, 1)
	go func() {
		for {
			in, err := stream.Recv()
			if err != nil {
				recvDone <- err
				return
			}
			if in.Kind != agentv1.Envelope_COMMAND || in.GetCommand() == nil {
				continue
			}
			cmd := in.GetCommand()
			code, msg, data := executor.Execute(ctx, cmd.Action, cmd.Params)
			log.Printf("执行指令 %s -> code=%d", cmd.Action, code)
			res := &agentv1.Envelope{
				HostId: *hostID,
				Kind:   agentv1.Envelope_COMMAND_RESULT,
				Payload: &agentv1.Envelope_CommandResult{CommandResult: &agentv1.CommandResult{
					Id: cmd.Id, Code: code, Message: msg, Data: data,
				}},
			}
			if err := send(res); err != nil {
				recvDone <- err
				return
			}
		}
	}()

	// 定期上报心跳 + 指标
	ticker := time.NewTicker(time.Duration(*interval) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-recvDone:
			return fmt.Errorf("接收循环退出: %w", err)
		case <-ticker.C:
			hb := &agentv1.Envelope{HostId: *hostID, Kind: agentv1.Envelope_HEARTBEAT,
				Payload: &agentv1.Envelope_Heartbeat{Heartbeat: &agentv1.Heartbeat{Timestamp: time.Now().Unix()}}}
			if err := send(hb); err != nil {
				return err
			}
			m := collector.Collect(ctx)
			env := &agentv1.Envelope{HostId: *hostID, Kind: agentv1.Envelope_METRICS,
				Payload: &agentv1.Envelope_Metrics{Metrics: m}}
			if err := send(env); err != nil {
				return err
			}
		}
	}
}

func splitRoots(s string) []string {
	out := []string{}
	for _, r := range strings.Split(s, ",") {
		r = strings.TrimSpace(r)
		if r != "" {
			out = append(out, r)
		}
	}
	return out
}

var _ = io.EOF
