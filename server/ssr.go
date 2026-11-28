package main

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"strings"
	"time"
)

// bootData 首屏内嵌数据，前端 React 挂载后直接复用，避免重复请求
type bootData struct {
	Hosts     []map[string]interface{}          `json:"hosts"`
	Summaries map[string]map[string]interface{} `json:"summaries"`
	ServerTS  int64                             `json:"ts"`
}

// renderHomePage 服务端直出首屏：把服务器卡片烘进 HTML，浏览器一次请求即可见内容
func renderHomePage(store *Store, webDir string) (string, error) {
	raw, err := os.ReadFile(webDir + "/index.html")
	if err != nil {
		return "", err
	}
	doc := string(raw)

	hosts, _ := store.ListHosts()
	if hosts == nil {
		hosts = []map[string]interface{}{}
	}
	summaries := map[string]map[string]interface{}{}
	online := 0
	for _, h := range hosts {
		if h["status"] == "online" {
			online++
		}
		if m, err := store.GetLatestMetrics(fmt.Sprint(h["host_id"])); err == nil {
			summaries[fmt.Sprint(h["host_id"])] = m
		}
	}

	boot := bootData{Hosts: hosts, Summaries: summaries, ServerTS: time.Now().Unix()}
	bootJSON, _ := json.Marshal(boot)

	// 构造直出的首屏 HTML（贴纸卡片风格，样式内联以保证 JS 未加载时也好看）
	var b strings.Builder
	b.WriteString(`<div id="ssr-home" style="font-family:var(--font-hand);">`)
	// 顶部标题
	b.WriteString(`<div style="font-size:26px;font-weight:700;color:#4f4a44;margin:4px 0 16px;font-family:'Kaiti SC','KaiTi',serif;">我的服务器</div>`)
	// 统计卡
	b.WriteString(`<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:18px;">`)
	statCards := []struct {
		label string
		val   interface{}
	}{
		{"主机总数", len(hosts)}, {"在线主机", online}, {"离线主机", len(hosts) - online}, {"客户端版本", "v0.1.0"},
	}
	for _, s := range statCards {
		b.WriteString(fmt.Sprintf(`<div style="background:#fffefa;border:1.5px solid #e6e0d5;border-radius:16px;padding:14px 16px;box-shadow:0 3px 0 rgba(120,86,52,.08),0 10px 22px rgba(120,86,52,.08);"><div style="font-size:12px;color:#8e8880;">%s</div><div style="font-size:26px;font-weight:700;color:#d08a68;">%v</div></div>`, s.label, s.val))
	}
	b.WriteString(`</div>`)
	// 服务器卡片网格
	b.WriteString(`<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:18px;">`)
	for _, h := range hosts {
		id := html.EscapeString(fmt.Sprint(h["host_id"]))
		name := html.EscapeString(fmt.Sprint(h["hostname"]))
		ip := html.EscapeString(fmt.Sprint(h["ip"]))
		os := html.EscapeString(fmt.Sprint(h["os"]))
		status := fmt.Sprint(h["status"])
		onlineTxt := "离线"
		badge := "background:rgba(155,133,103,.14);color:#8e8880;"
		if status == "online" {
			onlineTxt = "在线"
			badge = "background:rgba(138,163,130,.18);color:#5f7d4f;"
		}
		cpu, mem, disk := "-", "-", "-"
		if m, ok := summaries[fmt.Sprint(h["host_id"])]; ok {
			cpu = fmt.Sprintf("%.0f%%", num(m["cpu"]))
			mem = fmt.Sprintf("%.0f%%", num(m["mem"]))
			disk = fmt.Sprintf("%.0f%%", num(m["disk"]))
		}
		b.WriteString(fmt.Sprintf(`<div data-host="%s" style="background:#fffefa;border:1.5px solid #e6e0d5;border-radius:18px;padding:18px;box-shadow:0 3px 0 rgba(120,86,52,.08),0 10px 22px rgba(120,86,52,.09);cursor:pointer;" onclick="window.__openHost&&window.__openHost('%s')">
			<div style="font-size:19px;font-weight:700;color:#4f4a44;margin-bottom:8px;">%s</div>
			<div style="font-size:12px;color:#8e8880;margin-bottom:14px;">%s · %s</div>
			<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:14px;">
				<div><div style="font-size:11px;color:#8e8880;">CPU</div><div style="font-size:16px;font-weight:700;color:#d08a68;">%s</div></div>
				<div><div style="font-size:11px;color:#8e8880;">内存</div><div style="font-size:16px;font-weight:700;color:#b96a58;">%s</div></div>
				<div><div style="font-size:11px;color:#8e8880;">磁盘</div><div style="font-size:16px;font-weight:700;color:#8aa382;">%s</div></div>
				<div><div style="font-size:11px;color:#8e8880;">状态</div><div style="font-size:12px;font-weight:700;%s;border-radius:8px;padding:2px 6px;display:inline-block;">%s</div></div>
			</div>
			<div style="text-align:right;"><span style="display:inline-block;background:#d08a68;color:#fff;border-radius:10px;padding:6px 14px;font-size:13px;box-shadow:0 2px 0 rgba(120,86,52,.2);">进入管理 →</span></div>
		</div>`, id, id, name, ip, os, cpu, mem, disk, badge, onlineTxt))
	}
	b.WriteString(`</div></div>`)
	ssrHTML := b.String()

	// 替换 #root 内的 boot-loader 为直出内容
	doc = strings.Replace(doc, `<div id="boot-loader"`, `<div id="ssr-slot" style="display:none"><div id="boot-loader"`, 1)
	// 找到 ssr-slot 结束：在 </div></div> 之后插入 SSR 内容（简单做法：在 script 标签前插入并保留空 root）
	// 直接重建 body：用 SSR 内容替换原 root 块
	start := strings.Index(doc, `<div id="root">`)
	end := strings.Index(doc, `</body>`)
	if start >= 0 && end > start {
		inject := fmt.Sprintf(`<div id="root"></div>
    <div id="ssr-home-wrap">%s</div>
    <script>window.__BOOT__=%s;window.__openHost=function(id){window.__PENDING_HOST__=id;};</script>`, ssrHTML, bootJSON)
		doc = doc[:start] + inject + doc[end:]
	}
	return doc, nil
}

func num(v interface{}) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	}
	return 0
}
