package main

import (
	"context"
	"time"

	agentv1 "cloudpanel/gen/agentv1"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/host"
	"github.com/shirou/gopsutil/v3/load"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/net"
)

// Collector 采集主机实时指标。网络/磁盘计数器用上次采样做差值，得到速率。
type Collector struct {
	lastNet   net.IOCountersStat
	lastNetAt time.Time
	bootTime  uint64
}

func NewCollector() *Collector {
	c := &Collector{}
	if h, err := host.Info(); err == nil {
		c.bootTime = h.BootTime
	}
	if n, err := net.IOCounters(false); err == nil && len(n) > 0 {
		c.lastNet = n[0]
		c.lastNetAt = time.Now()
	}
	return c
}

// Collect 返回一批指标快照。
func (c *Collector) Collect(ctx context.Context) *agentv1.MetricsBatch {
	now := time.Now()
	b := &agentv1.MetricsBatch{Timestamp: now.Unix()}

	if p, err := cpu.PercentWithContext(ctx, 0, false); err == nil && len(p) > 0 {
		b.CpuUsage = p[0]
	}
	if v, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		b.MemTotal = float64(v.Total)
		b.MemUsed = float64(v.Used)
		b.MemUsage = v.UsedPercent
	}
	if d, err := disk.UsageWithContext(ctx, "/"); err == nil {
		b.DiskTotal = float64(d.Total)
		b.DiskUsed = float64(d.Used)
		b.DiskUsage = d.UsedPercent
	}
	if l, err := load.AvgWithContext(ctx); err == nil {
		b.Load1 = l.Load1
	}
	if h, err := host.InfoWithContext(ctx); err == nil {
		b.Uptime = int64(h.Uptime)
		b.ProcessCount = int32(h.Procs)
	}
	// 网络速率（字节/秒）
	if n, err := net.IOCountersWithContext(ctx, false); err == nil && len(n) > 0 {
		cur := n[0]
		if !c.lastNetAt.IsZero() {
			secs := now.Sub(c.lastNetAt).Seconds()
			if secs > 0 {
				b.NetRxBytes = float64(cur.BytesRecv-c.lastNet.BytesRecv) / secs
				b.NetTxBytes = float64(cur.BytesSent-c.lastNet.BytesSent) / secs
			}
		}
		c.lastNet = cur
		c.lastNetAt = now
	}
	return b
}
