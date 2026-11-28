package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	sessionCookieName = "cp_session"
	sessionTTLSeconds = 7 * 24 * 3600 // 7 天
)

// Auth 极简登录鉴权：单一密码 + 内存会话 + HttpOnly Cookie。
// 自用场景不需要多用户/RBAC，一个密码即可挡住公网裸奔。
type Auth struct {
	password string
	enabled  bool
	mu       sync.Mutex
	sessions map[string]int64 // token -> 过期时间戳(秒)
}

func NewAuth(password string) *Auth {
	return &Auth{
		password: password,
		enabled:  password != "",
		sessions: map[string]int64{},
	}
}

func (a *Auth) Enabled() bool { return a.enabled }

func (a *Auth) checkPassword(p string) bool {
	if !a.enabled {
		return false
	}
	// 定长比较，避免时序侧信道
	x, y := []byte(p), []byte(a.password)
	if len(x) != len(y) {
		// 仍做一次比较，避免长度差异泄露
		subtle.ConstantTimeCompare(x, x)
		return false
	}
	return subtle.ConstantTimeCompare(x, y) == 1
}

func (a *Auth) newSession() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)
	a.mu.Lock()
	a.sessions[token] = time.Now().Unix() + sessionTTLSeconds
	a.mu.Unlock()
	return token, nil
}

func (a *Auth) valid(token string) bool {
	if token == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.sessions[token]
	if !ok {
		return false
	}
	if time.Now().Unix() > exp {
		delete(a.sessions, token)
		return false
	}
	return true
}

// Middleware 保护除白名单外的所有请求。白名单：登录接口、登录页、静态资源。
func (a *Auth) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !a.enabled {
			c.Next()
			return
		}
		path := c.Request.URL.Path
		// 登录接口与登录页放行
		if path == "/api/login" || path == "/login" || strings.HasPrefix(path, "/assets/") {
			c.Next()
			return
		}
		// API 未登录返回 401
		if strings.HasPrefix(path, "/api/") {
			tok, _ := c.Cookie(sessionCookieName)
			if !a.valid(tok) {
				c.AbortWithStatusJSON(401, gin.H{"error": "未登录", "code": 401})
				return
			}
			c.Next()
			return
		}
		// 页面：未登录重定向到登录页
		tok, _ := c.Cookie(sessionCookieName)
		if !a.valid(tok) {
			c.Redirect(http.StatusFound, "/login")
			c.Abort()
			return
		}
		c.Next()
	}
}

func (a *Auth) registerRoutes(r *gin.Engine) {
	if !a.enabled {
		return
	}
	r.POST("/api/login", func(c *gin.Context) {
		var req struct {
			Password string `json:"password"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(400, gin.H{"ok": false, "message": "请求格式错误"})
			return
		}
		if !a.checkPassword(req.Password) {
			c.JSON(200, gin.H{"ok": false, "message": "密码错误"})
			return
		}
		token, err := a.newSession()
		if err != nil {
			c.JSON(500, gin.H{"ok": false, "message": "会话创建失败"})
			return
		}
		c.SetSameSite(http.SameSiteLaxMode)
		c.SetCookie(sessionCookieName, token, sessionTTLSeconds, "/", "", false, true) // HttpOnly
		c.JSON(200, gin.H{"ok": true})
	})
	r.POST("/api/logout", func(c *gin.Context) {
		if tok, err := c.Cookie(sessionCookieName); err == nil {
			a.mu.Lock()
			delete(a.sessions, tok)
			a.mu.Unlock()
		}
		c.SetCookie(sessionCookieName, "", -1, "/", "", false, true)
		c.JSON(200, gin.H{"ok": true})
	})
	r.GET("/api/session", func(c *gin.Context) {
		tok, _ := c.Cookie(sessionCookieName)
		c.JSON(200, gin.H{"auth": true, "logged": a.valid(tok)})
	})
	r.GET("/login", func(c *gin.Context) {
		c.Header("Content-Type", "text/html; charset=utf-8")
		c.String(200, loginHTML)
	})
}

const loginHTML = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>登录 · CloudPanel</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;
 background:#f7f2e8;font-family:'Kaiti SC','KaiTi',-apple-system,sans-serif;color:#4f4a44;
 background-image:radial-gradient(#e6dcc8 0.5px,transparent 0.5px);background-size:18px 18px}
.card{background:#fffefa;border:1.5px solid #e6e0d5;border-radius:20px;padding:38px 34px;width:min(90vw,380px);
 box-shadow:0 4px 0 rgba(120,86,52,.08),0 16px 40px rgba(120,86,52,.12);text-align:center}
.logo{font-size:26px;font-weight:700;margin-bottom:6px}.logo span{color:#d08a68}
.sub{font-size:13px;color:#8e8880;margin-bottom:26px}
input{width:100%;padding:13px 15px;border:1.5px solid #e6e0d5;border-radius:12px;font-size:15px;
 background:#faf6ef;outline:none;margin-bottom:14px;font-family:inherit}
input:focus{border-color:#d08a68}
button{width:100%;padding:13px;border:none;border-radius:12px;background:#d08a68;color:#fff;
 font-size:16px;font-weight:700;cursor:pointer;box-shadow:0 3px 0 rgba(120,86,52,.25)}
button:active{transform:translateY(2px);box-shadow:0 1px 0 rgba(120,86,52,.25)}
.err{color:#b96a58;font-size:13px;min-height:18px;margin-bottom:8px}
.foot{margin-top:20px;font-size:11px;color:#b0a89c}
</style></head><body>
<div class="card">
 <div class="logo">Cloud<span>Panel</span></div>
 <div class="sub">🔒 我的云服务器手帐</div>
 <div class="err" id="err"></div>
 <input type="password" id="pw" placeholder="请输入访问密码" autofocus>
 <button id="go">翻开手帐</button>
 <div class="foot">仅限本人使用 · 会话保留 7 天</div>
</div>
<script>
async function login(){
 const pw=document.getElementById('pw').value;
 const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})});
 const d=await r.json();
 if(d.ok){location.href='/'}else{document.getElementById('err').textContent=d.message||'登录失败'}
}
document.getElementById('go').onclick=login;
document.getElementById('pw').onkeydown=e=>{if(e.key==='Enter')login()};
</script></body></html>`

var _ = fmt.Sprintf
