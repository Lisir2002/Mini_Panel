package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Executor 执行 Server 下发的运维指令。所有命令均带上下文超时，
// 文件类指令受根目录白名单 + 敏感文件黑名单双重约束。
type Executor struct {
	allowedRoots []string
}

// 敏感文件/目录：即使落在白名单内也拒绝访问
var deniedPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(^|/)shadow$`),
	regexp.MustCompile(`(^|/)gshadow$`),
	regexp.MustCompile(`(^|/)id_rsa$`),
	regexp.MustCompile(`(^|/)id_ed25519$`),
	regexp.MustCompile(`(^|/)\.ssh(/|$)`),
	regexp.MustCompile(`(^|/)ca\.key$`),
	regexp.MustCompile(`(^|/)server\.key$`),
	regexp.MustCompile(`(^|/)\.env$`),
}

var serviceNameRE = regexp.MustCompile(`^[a-zA-Z0-9_.@-]+$`)

type result struct {
	code    int32
	message string
	data    interface{}
}

// Execute 分派指令。返回 (code, message, dataJSON)
func (e *Executor) Execute(ctx context.Context, action string, params map[string]string) (int32, string, string) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	var r result
	switch action {
	case "ping":
		r = result{0, "pong", map[string]string{"time": time.Now().Format(time.RFC3339)}}
	case "list_services":
		r = e.listServices(ctx)
	case "service_action":
		r = e.serviceAction(ctx, params)
	case "list_processes":
		r = e.listProcesses(ctx)
	case "list_dir":
		r = e.listDir(params["path"])
	case "read_file":
		r = e.readFile(params["path"])
	case "write_file":
		r = e.writeFile(params["path"], params["content"])
	case "host_info":
		r = e.hostInfo(ctx)
	// —— 站点管理 ——
	case "site_discover":
		r = e.discoverSites(ctx)
	case "site_action":
		r = e.siteAction(ctx, params)
	case "site_read_config":
		r = e.siteReadConfig(params)
	case "site_write_config":
		r = e.siteWriteConfig(params)
	case "site_upload":
		r = e.siteUpload(ctx, params)
	case "site_rollback":
		r = e.siteRollback(ctx, params)
	default:
		r = result{-1, "未知指令: " + action, nil}
	}
	data, _ := json.Marshal(r.data)
	return r.code, r.message, string(data)
}

// safePath 校验路径是否在白名单根目录内且非敏感文件。
func (e *Executor) safePath(p string) (string, error) {
	if p == "" {
		return "", fmt.Errorf("路径为空")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	clean := filepath.Clean(abs)
	for _, pat := range deniedPatterns {
		if pat.MatchString(clean) {
			return "", fmt.Errorf("拒绝访问敏感路径: %s", clean)
		}
	}
	for _, root := range e.allowedRoots {
		r, _ := filepath.Abs(root)
		if clean == r || strings.HasPrefix(clean, r+string(os.PathSeparator)) {
			return clean, nil
		}
	}
	return "", fmt.Errorf("路径不在白名单内: %s (允许的 root: %v)", clean, e.allowedRoots)
}

func (e *Executor) listServices(ctx context.Context) result {
	out, err := exec.CommandContext(ctx, "systemctl", "list-units", "--type=service", "--all",
		"--no-legend", "--no-pager").Output()
	if err != nil {
		return result{-1, "systemctl 失败: " + err.Error(), nil}
	}
	type svc struct {
		Name   string `json:"name"`
		Load   string `json:"load"`
		Active string `json:"active"`
		Sub    string `json:"sub"`
		Desc   string `json:"desc"`
	}
	list := []svc{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		desc := ""
		if len(f) > 4 {
			desc = strings.Join(f[4:], " ")
		}
		list = append(list, svc{f[0], f[1], f[2], f[3], desc})
	}
	return result{0, fmt.Sprintf("共 %d 个服务", len(list)), list}
}

func (e *Executor) serviceAction(ctx context.Context, p map[string]string) result {
	name, action := p["service"], p["action"]
	if !serviceNameRE.MatchString(name) {
		return result{-1, "非法的服务名: " + name, nil}
	}
	var args []string
	switch action {
	case "start", "stop", "restart", "enable", "disable":
		args = []string{action, name}
	case "status":
		args = []string{"status", name, "--no-pager", "-l"}
	default:
		return result{-1, "不支持的服务操作: " + action, nil}
	}
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	code := int32(0)
	if err != nil {
		code = -1
	}
	return result{code, strings.TrimSpace(string(out)), map[string]string{"name": name, "action": action}}
}

func (e *Executor) listProcesses(ctx context.Context) result {
	out, err := exec.CommandContext(ctx, "ps", "-eo", "pid,comm,%cpu,%mem,stat,args", "--sort=-%cpu").Output()
	if err != nil {
		return result{-1, "ps 失败: " + err.Error(), nil}
	}
	return result{0, "ok", string(out)}
}

func (e *Executor) listDir(p string) result {
	abs, err := e.safePath(p)
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	type item struct {
		Name  string `json:"name"`
		IsDir bool   `json:"is_dir"`
		Size  int64  `json:"size"`
		Mode  string `json:"mode"`
	}
	list := []item{}
	for _, en := range entries {
		info, _ := en.Info()
		size := int64(0)
		if info != nil {
			size = info.Size()
		}
		list = append(list, item{en.Name(), en.IsDir(), size, en.Type().String()})
	}
	return result{0, abs, map[string]interface{}{"path": abs, "items": list}}
}

func (e *Executor) readFile(p string) result {
	abs, err := e.safePath(p)
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	info, err := os.Stat(abs)
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	if info.Size() > 2<<20 {
		return result{-1, "文件超过 2MB，不支持在线读取", nil}
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	return result{0, abs, map[string]string{"path": abs, "content": string(data)}}
}

func (e *Executor) writeFile(p, content string) result {
	abs, err := e.safePath(p)
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	if err := os.WriteFile(abs, []byte(content), 0644); err != nil {
		return result{-1, err.Error(), nil}
	}
	return result{0, "已写入 " + abs, map[string]string{"path": abs}}
}

func (e *Executor) hostInfo(ctx context.Context) result {
	out, err := exec.CommandContext(ctx, "hostnamectl").Output()
	if err != nil {
		return result{-1, err.Error(), nil}
	}
	return result{0, "ok", string(out)}
}
