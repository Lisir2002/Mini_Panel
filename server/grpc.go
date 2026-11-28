package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"

	agentv1 "cloudpanel/gen/agentv1"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// CommandDispatcher 管理 RPC 调用与 Agent 之间的指令请求/响应匹配。
type CommandDispatcher struct {
	mu      sync.Mutex
	streams map[string]agentv1.AgentService_ChannelServer // hostID -> 流
	waiters map[string]chan *agentv1.CommandResult        // cmdID -> 结果通道
	sendMu  map[string]*sync.Mutex                        // hostID -> 发送锁
}

func NewCommandDispatcher() *CommandDispatcher {
	return &CommandDispatcher{
		streams: map[string]agentv1.AgentService_ChannelServer{},
		waiters: map[string]chan *agentv1.CommandResult{},
		sendMu:  map[string]*sync.Mutex{},
	}
}

// Dispatch 向指定主机下发指令，等待结果（最多 25 秒）。
func (d *CommandDispatcher) Dispatch(hostID, action string, params map[string]string) (*agentv1.CommandResult, error) {
	d.mu.Lock()
	stream, ok := d.streams[hostID]
	sendMu := d.sendMu[hostID]
	d.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("主机 %s 不在线", hostID)
	}
	cmdID := fmt.Sprintf("cmd-%d-%d", time.Now().UnixNano(), workerID.Add(1))
	ch := make(chan *agentv1.CommandResult, 1)
	d.mu.Lock()
	d.waiters[cmdID] = ch
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.waiters, cmdID)
		d.mu.Unlock()
	}()

	env := &agentv1.Envelope{
		HostId: hostID,
		Kind:   agentv1.Envelope_COMMAND,
		Payload: &agentv1.Envelope_Command{Command: &agentv1.Command{
			Id: cmdID, Action: action, Params: params,
		}},
	}
	sendMu.Lock()
	err := stream.Send(env)
	sendMu.Unlock()
	if err != nil {
		return nil, err
	}
	select {
	case res := <-ch:
		return res, nil
	case <-time.After(25 * time.Second):
		return nil, fmt.Errorf("指令超时")
	}
}

type grpcServer struct {
	agentv1.UnimplementedAgentServiceServer
	store  *Store
	alerts *AlertEngine
	cmd    *CommandDispatcher
}

// Channel 处理 Agent 双向流。
func (s *grpcServer) Channel(stream agentv1.AgentService_ChannelServer) error {
	// mTLS: 从证书 CN 取主机身份
	hostID, err := peerHostID(stream.Context())
	if err != nil {
		return status.Error(codes.Unauthenticated, err.Error())
	}
	remoteIP := peerIP(stream.Context())
	sig := make(chan struct{})
	go s.watchStream(stream.Context(), sig, func() {
		s.cmd.mu.Lock()
		if s.cmd.streams[hostID] == stream {
			delete(s.cmd.streams, hostID)
			delete(s.cmd.sendMu, hostID)
		}
		s.cmd.mu.Unlock()
		s.store.db.Exec(`UPDATE hosts SET status='offline' WHERE host_id=?`, hostID)
		log.Printf("主机 %s 断开", hostID)
	})
	defer close(sig)

	for {
		in, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		// 校验 Envelope 里的 host_id 与证书 CN 一致，防止冒充
		if in.HostId != hostID {
			return status.Errorf(codes.PermissionDenied, "host_id 与证书身份不符: %s vs %s", in.HostId, hostID)
		}
		switch in.Kind {
		case agentv1.Envelope_REGISTER:
			if r := in.GetRegister(); r != nil {
				if err := s.store.UpsertHost(r, remoteIP); err != nil {
					log.Printf("注册入库失败: %v", err)
				}
				s.cmd.mu.Lock()
				s.cmd.streams[hostID] = stream
				if s.cmd.sendMu[hostID] == nil {
					s.cmd.sendMu[hostID] = &sync.Mutex{}
				}
				s.cmd.mu.Unlock()
				log.Printf("主机 %s 注册 (IP=%s, os=%s)", hostID, remoteIP, r.Os)
			}
		case agentv1.Envelope_HEARTBEAT:
			s.store.UpdateHeartbeat(hostID)
		case agentv1.Envelope_METRICS:
			if m := in.GetMetrics(); m != nil {
				if err := s.store.InsertMetrics(hostID, m); err != nil {
					log.Printf("指标入库失败: %v", err)
				}
				s.alerts.Evaluate(hostID, m)
				broadcastMetric(hostID, m)
			}
		case agentv1.Envelope_COMMAND_RESULT:
			if r := in.GetCommandResult(); r != nil {
				s.cmd.mu.Lock()
				if ch, ok := s.cmd.waiters[r.Id]; ok {
					ch <- r
				}
				s.cmd.mu.Unlock()
				paramsJSON, _ := json.Marshal("")
				s.store.AddAudit(hostID, "command_result:"+r.Id, string(paramsJSON), r.Message, r.Code, "agent")
			}
		}
	}
}

func (s *grpcServer) watchStream(ctx context.Context, sig <-chan struct{}, onClose func()) {
	select {
	case <-ctx.Done():
		onClose()
	case <-sig:
	}
}

func peerHostID(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", fmt.Errorf("无法获取对端信息")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return "", fmt.Errorf("连接未使用 TLS")
	}
	if len(tlsInfo.State.PeerCertificates) == 0 {
		return "", fmt.Errorf("客户端未提供证书")
	}
	cert := tlsInfo.State.PeerCertificates[0]
	if err := cert.VerifyHostname(cert.Subject.CommonName); err != nil {
		_ = err // CN 自校验仅确认字段存在
	}
	return cert.Subject.CommonName, nil
}

func peerIP(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return ""
	}
	host, _, err := net.SplitHostPort(p.Addr.String())
	if err != nil {
		return p.Addr.String()
	}
	return host
}

// startGRPCServer 启动带 mTLS 的 gRPC 服务。
func startGRPCServer(addr string, store *Store, alerts *AlertEngine, cmd *CommandDispatcher) error {
	cert, err := tls.LoadX509KeyPair(*grpcCert, *grpcKey)
	if err != nil {
		return fmt.Errorf("加载 Server 证书失败: %w", err)
	}
	caPEM, err := os.ReadFile(*grpcCA)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS13,
	}
	creds := credentials.NewTLS(tlsCfg)
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	grpcSrv := grpc.NewServer(grpc.Creds(creds))
	agentv1.RegisterAgentServiceServer(grpcSrv, &grpcServer{store: store, alerts: alerts, cmd: cmd})
	log.Printf("gRPC mTLS 服务监听 %s", addr)
	return grpcSrv.Serve(lis)
}
