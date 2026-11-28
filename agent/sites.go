package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// discovered 是 Agent 上报给 Server 的单个发现候选（JSON 字段小写）
type discovered struct {
	Kind     string `json:"kind"`
	Identity string `json:"identity"`
	Name     string `json:"name"`
	Domain   string `json:"domain"`
	Ports    string `json:"ports"`
	RootPath string `json:"root_path"`
	Detail   string `json:"detail"`
}

// discoverSites 扫描本机四类站点源。探测只读，失败源跳过不报错。
func (e *Executor) discoverSites(ctx context.Context) result {
	all := []discovered{}
	all = append(all, e.discoverNginx(ctx)...)
	all = append(all, e.discoverSystemd(ctx)...)
	all = append(all, e.discoverDocker(ctx)...)
	return result{0, fmt.Sprintf("发现 %d 个候选", len(all)), all}
}

var (
	reServerName = regexp.MustCompile(`(?m)^\s*server_name\s+([^;]+);`)
	reListen     = regexp.MustCompile(`(?m)^\s*listen\s+([^;]+);`)
	reRoot       = regexp.MustCompile(`(?m)^\s*root\s+([^;]+);`)
	reProxyPass  = regexp.MustCompile(`(?m)^\s*proxy_pass\s+([^;]+);`)
)

// discoverNginx 解析 nginx 站点配置
func (e *Executor) discoverNginx(ctx context.Context) []discovered {
	out := []discovered{}
	dirs := []string{"/etc/nginx/sites-enabled", "/etc/nginx/conf.d"}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, en := range entries {
			if en.IsDir() {
				continue
			}
			name := en.Name()
			if !strings.HasSuffix(name, ".conf") && !strings.Contains(name, ".") && name != "default" {
				// sites-enabled 里的软链可能无扩展名，仍尝试
			}
			p := filepath.Join(dir, name)
			data, err := os.ReadFile(p)
			if err != nil || len(data) > 512*1024 {
				continue
			}
			text := string(data)
			sm := reServerName.FindStringSubmatch(text)
			domain := ""
			if len(sm) > 1 {
				fields := strings.Fields(sm[1])
				if len(fields) > 0 && fields[0] != "_" {
					domain = fields[0]
				}
			}
			ports := ""
			if lm := reListen.FindStringSubmatch(text); len(lm) > 1 {
				ports = strings.TrimSpace(lm[1])
			}
			root := ""
			if rm := reRoot.FindStringSubmatch(text); len(rm) > 1 {
				root = strings.TrimSpace(rm[1])
			}
			proxy := ""
			if pm := reProxyPass.FindStringSubmatch(text); len(pm) > 1 {
				proxy = strings.TrimSpace(pm[1])
			}
			if domain == "" && ports == "" && root == "" {
				continue
			}
			identity := domain
			if identity == "" {
				identity = name
			}
			out = append(out, discovered{
				Kind: "static", Identity: identity, Name: name,
				Domain: domain, Ports: ports, RootPath: root,
				Detail: fmt.Sprintf("配置文件: %s; 反代: %s", p, proxy),
			})
		}
	}
	return out
}

// discoverSystemd 扫描监听端口的 systemd 服务（有 ExecStart 且监听端口的自定义服务）
func (e *Executor) discoverSystemd(ctx context.Context) []discovered {
	out := []discovered{}
	// 只扫描非系统内置的 unit（/etc/systemd/system 下用户自建）
	dir := "/etc/systemd/system"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	// 取当前监听端口 -> pid
	portOwner := map[string]string{}
	if data, err := exec.CommandContext(ctx, "ss", "-tlnp").Output(); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			// 形如 LISTEN 0 4096 *:8080 *:* users:(("proc",pid=123,fd=7))
			pm := regexp.MustCompile(`[\*:\[]([0-9]+)\s`).FindStringSubmatch(line)
			um := regexp.MustCompile(`users:\(\("([^"]+)",pid=([0-9]+)`).FindStringSubmatch(line)
			if len(pm) > 1 && len(um) > 2 {
				portOwner[pm[1]] = um[1] + "|" + um[2]
			}
		}
	}
	for _, en := range entries {
		name := en.Name()
		if !strings.HasSuffix(name, ".service") || en.IsDir() {
			continue
		}
		// 跳过明显的系统服务
		if strings.HasPrefix(name, "systemd-") || strings.HasPrefix(name, "dbus") || name == "cloudpanel-agent.service" || name == "cloudpanel-server.service" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		text := string(data)
		// 需要 ExecStart（真正的业务服务）
		if !strings.Contains(text, "ExecStart=") {
			continue
		}
		ports := []string{}
		for port, owner := range portOwner {
			proc := strings.Split(owner, "|")[0]
			if strings.Contains(strings.ToLower(name), strings.ToLower(proc)) || strings.Contains(strings.ToLower(text), strings.ToLower(proc)) {
				ports = append(ports, port)
			}
		}
		unit := strings.TrimSuffix(name, ".service")
		out = append(out, discovered{
			Kind: "app", Identity: unit, Name: unit,
			Ports:  strings.Join(ports, ","),
			Detail: "systemd 服务: " + name,
		})
	}
	return out
}

// discoverDocker 扫描运行中的容器（有端口映射或 web 镜像的）
func (e *Executor) discoverDocker(ctx context.Context) []discovered {
	out := []discovered{}
	if _, err := exec.LookPath("docker"); err != nil {
		return out
	}
	cmd := exec.CommandContext(ctx, "docker", "ps", "--format", "{{.Names}}|{{.Image}}|{{.Ports}}")
	data, err := cmd.Output()
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 2 {
			continue
		}
		name, image, ports := parts[0], parts[1], ""
		if len(parts) > 2 {
			ports = parts[2]
		}
		// 提取对外端口
		pubPorts := []string{}
		for _, seg := range strings.Split(ports, ",") {
			seg = strings.TrimSpace(seg)
			if strings.Contains(seg, "->") {
				// 0.0.0.0:8080->80/tcp
				left := strings.Split(seg, "->")[0]
				idx := strings.LastIndex(left, ":")
				if idx >= 0 {
					pubPorts = append(pubPorts, left[idx+1:])
				}
			}
		}
		out = append(out, discovered{
			Kind: "docker", Identity: name, Name: name,
			Ports:  strings.Join(pubPorts, ","),
			Detail: fmt.Sprintf("镜像: %s; 端口: %s", image, ports),
		})
	}
	return out
}

// siteAction 按 Kind 分发启停/重载操作
func (e *Executor) siteAction(ctx context.Context, p map[string]string) result {
	kind := p["kind"]
	op := p["op"]
	var args []string
	switch kind {
	case "app", "classic":
		unit := p["unit_name"]
		if !serviceNameRE.MatchString(unit) {
			return result{-1, "非法服务名: " + unit, nil}
		}
		switch op {
		case "start", "stop", "restart":
			args = []string{op, unit}
		case "reload":
			args = []string{"restart", unit}
		default:
			return result{-1, "不支持的操作: " + op, nil}
		}
		out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
		code := int32(0)
		if err != nil {
			code = -1
		}
		return result{code, strings.TrimSpace(string(out)), map[string]string{"unit": unit, "op": op}}
	case "static":
		if op != "reload" && op != "restart" {
			return result{-1, "静态站点仅支持 reload", nil}
		}
		out, err := exec.CommandContext(ctx, "nginx", "-s", "reload").CombinedOutput()
		code := int32(0)
		if err != nil {
			code = -1
		}
		return result{code, strings.TrimSpace(string(out)), map[string]string{"op": "reload"}}
	case "docker":
		container := p["container"]
		if !serviceNameRE.MatchString(container) {
			return result{-1, "非法容器名", nil}
		}
		switch op {
		case "start", "stop", "restart":
			args = []string{op, container}
		case "reload":
			args = []string{"restart", container}
		default:
			return result{-1, "不支持的操作", nil}
		}
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		code := int32(0)
		if err != nil {
			code = -1
		}
		return result{code, strings.TrimSpace(string(out)), map[string]string{"container": container, "op": op}}
	}
	return result{-1, "未知站点类型: " + kind, nil}
}

// siteReadConfig 读取站点配置（复用 safePath 白名单）
func (e *Executor) siteReadConfig(p map[string]string) result {
	abs, err := e.safePath(p["path"])
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	if len(data) > 2<<20 {
		return result{-1, "配置文件超过 2MB", nil}
	}
	return result{0, "ok", map[string]string{"path": abs, "content": string(data)}}
}

// siteWriteConfig 写配置，写前自动备份
func (e *Executor) siteWriteConfig(p map[string]string) result {
	abs, err := e.safePath(p["path"])
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	// 确保父目录存在
	os.MkdirAll(filepath.Dir(abs), 0755)
	// 备份原文件
	if old, err := os.ReadFile(abs); err == nil {
		bak := fmt.Sprintf("%s.bak.%d", abs, time.Now().Unix())
		os.WriteFile(bak, old, 0644)
	}
	if err := os.WriteFile(abs, []byte(p["content"]), 0644); err != nil {
		return result{-1, err.Error(), nil}
	}
	return result{0, "已写入并备份: " + abs, map[string]string{"path": abs}}
}

// siteUpload 上传文件到站点根目录（校验路径在 root_path 内 + 敏感文件黑名单 + 自动备份）
func (e *Executor) siteUpload(ctx context.Context, p map[string]string) result {
	root := p["root_path"]
	rel := p["rel_path"]
	if root == "" || rel == "" {
		return result{-1, "缺少 root_path 或 rel_path", nil}
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	// 目标 = root + 相对路径，防目录穿越
	target := filepath.Join(rootAbs, rel)
	clean := filepath.Clean(target)
	if clean != rootAbs && !strings.HasPrefix(clean, rootAbs+string(os.PathSeparator)) {
		return result{-1, "目标路径越出站点根目录", nil}
	}
	// 敏感文件黑名单
	for _, pat := range deniedPatterns {
		if pat.MatchString(clean) {
			return result{-1, "拒绝写入敏感路径: " + clean, nil}
		}
	}
	content, err := base64.StdEncoding.DecodeString(p["content_b64"])
	if err != nil {
		return result{-1, "内容解码失败", nil}
	}
	if len(content) > 2<<20 {
		return result{-1, "文件超过 2MB", nil}
	}
	// 确保父目录存在
	os.MkdirAll(filepath.Dir(clean), 0755)
	// 备份原文件
	if old, err := os.ReadFile(clean); err == nil {
		bak := fmt.Sprintf("%s.bak.%d", clean, time.Now().Unix())
		os.WriteFile(bak, old, 0644)
	}
	if err := os.WriteFile(clean, content, 0644); err != nil {
		return result{-1, err.Error(), nil}
	}
	// 可选 reload
	reloaded := false
	if p["reload"] == "true" {
		r := e.siteAction(ctx, map[string]string{"kind": p["kind"], "op": "reload", "unit_name": p["unit_name"], "container": p["container"]})
		reloaded = r.code == 0
	}
	return result{0, "已上传: " + clean, map[string]interface{}{"path": clean, "size": len(content), "reloaded": reloaded}}
}

// siteRollback 把最新的 .bak 恢复到目标路径
func (e *Executor) siteRollback(ctx context.Context, p map[string]string) result {
	rootAbs, err := filepath.Abs(p["root_path"])
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	target := filepath.Clean(filepath.Join(rootAbs, p["rel_path"]))
	if target != rootAbs && !strings.HasPrefix(target, rootAbs+string(os.PathSeparator)) {
		return result{-1, "目标路径越出站点根目录", nil}
	}
	dir := filepath.Dir(target)
	base := filepath.Base(target)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	type bak struct {
		path string
		ts   int64
	}
	var baks []bak
	for _, en := range entries {
		n := en.Name()
		if !strings.HasPrefix(n, base+".bak.") {
			continue
		}
		ts, _ := strconv.ParseInt(strings.TrimPrefix(n, base+".bak."), 10, 64)
		baks = append(baks, bak{filepath.Join(dir, n), ts})
	}
	if len(baks) == 0 {
		return result{-1, "没有找到备份文件", nil}
	}
	sort.Slice(baks, func(i, j int) bool { return baks[i].ts > baks[j].ts })
	data, err := os.ReadFile(baks[0].path)
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	if err := os.WriteFile(target, data, 0644); err != nil {
		return result{-1, err.Error(), nil}
	}
	// 删除用掉的备份
	os.Remove(baks[0].path)
	return result{0, "已回滚到: " + baks[0].path, map[string]string{"restored_from": baks[0].path}}
}
