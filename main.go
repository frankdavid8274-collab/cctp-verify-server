package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	sessionHours = 12
	pageSize     = 25
	keyAlphabet  = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

var (
	db            *pgxpool.Pool
	adminPassword string
	secretKey     string
	sessionSecret []byte
)

// ============================================================
// Embedded admin console styles
// ============================================================

const appCSS = `
:root{--bg:#f3f6fa;--card:#fff;--ink:#10243d;--muted:#60748b;--line:#dce5ef;--accent:#126b63;--accent-strong:#0b514b;--accent-soft:#e7f4f2;--danger:#b42318;--danger-soft:#fef0ee;--shadow:0 12px 36px rgba(16,36,61,.08);--radius:16px;font-family:"Segoe UI",system-ui,-apple-system,BlinkMacSystemFont,sans-serif}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--ink);font-size:15px}
a{color:var(--accent);text-decoration:none}
button,input{font:inherit}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:18px;padding:16px 28px;background:var(--card);border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:12px}
.brand-mark{width:42px;height:42px;display:inline-grid;place-items:center;border-radius:12px;background:var(--accent);color:#fff;font-weight:800;font-size:21px;letter-spacing:-1px;box-shadow:0 6px 16px rgba(18,107,99,.25)}
.eyebrow{color:var(--accent);font-size:10px;font-weight:800;letter-spacing:.16em}
.brand-name{font-size:19px;font-weight:800;letter-spacing:-.02em}
.topbar-actions{display:flex;align-items:center;gap:8px}
.btn{display:inline-flex;align-items:center;justify-content:center;text-decoration:none;border:1px solid transparent;border-radius:10px;padding:9px 14px;cursor:pointer;font-weight:700;font-size:13px;transition:background .15s,border-color .15s,color .15s,opacity .15s}
.btn.primary{background:var(--accent);color:#fff}
.btn.primary:hover{background:var(--accent-strong)}
.btn.ghost{background:transparent;color:var(--muted)}
.btn.ghost:hover,.btn.ghost.active{color:var(--ink);background:#eef3f8}
.btn.danger{background:var(--danger);color:#fff}
.btn.danger:hover{background:#8f1b13}
.btn.small{padding:6px 9px;font-size:11px}
.btn.wide{width:100%;height:44px;margin-top:8px}
.page{max-width:1560px;margin:0 auto;padding:24px 28px 40px}
.summary-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin-bottom:18px}
.metric{padding:18px 20px;border:1px solid var(--line);border-radius:var(--radius);background:var(--card);box-shadow:0 2px 10px rgba(16,36,61,.035)}
.metric span{display:block;color:var(--muted);font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.07em}
.metric strong{display:block;margin:8px 0 5px;font-size:34px;letter-spacing:-.04em;line-height:1}
.metric small{color:#8a9aad;font-size:12px}
.panel{border:1px solid var(--line);border-radius:var(--radius);background:var(--card);box-shadow:var(--shadow);overflow:hidden;margin-bottom:18px}
.panel-head{padding:18px 20px 0}
.panel-head h2{margin:0 0 5px;font-size:17px;letter-spacing:-.02em}
.muted{color:var(--muted);font-size:13px;margin:0}
.toolbar{display:flex;align-items:flex-end;flex-wrap:wrap;gap:10px;padding:16px 18px;border-bottom:1px solid var(--line);background:#fcfdfe}
input[type=text],input[type=search],input[type=date],input[type=password]{width:100%;height:42px;border:1px solid var(--line);border-radius:10px;background:#fff;color:var(--ink);padding:0 12px;outline:none}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(18,107,99,.12)}
.search{flex:1 1 260px;min-width:220px}
.form-grid{display:flex;align-items:flex-end;flex-wrap:wrap;gap:10px;padding:16px 20px}
.form-grid label{display:grid;gap:5px;min-width:210px;color:var(--muted);font-size:12px;font-weight:700}
.form-grid label:first-child{flex:1}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;min-width:1080px}
th{text-align:left;padding:12px 14px;background:#f7f9fc;border-bottom:1px solid var(--line);color:#536981;font-size:10.5px;font-weight:800;letter-spacing:.07em;text-transform:uppercase;white-space:nowrap}
td{padding:12px 14px;border-bottom:1px solid #edf2f7;vertical-align:top;font-size:13px;line-height:1.4}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover{background:#f8fbfd}
.time{white-space:nowrap;color:var(--muted);font-size:12px}
.mono{font-family:"Cascadia Mono",Consolas,monospace;font-size:12px}
.strong{font-weight:700}
.key{white-space:nowrap}
.key code{font-family:"Cascadia Mono",Consolas,monospace;font-size:11.5px;font-weight:700;user-select:all}
.empty{color:var(--muted);text-align:center;padding:42px 18px}
.badge{display:inline-block;padding:4px 8px;border-radius:999px;background:var(--danger-soft);color:var(--danger);border:1px solid #f6d4d0;font-size:10px;font-weight:800;letter-spacing:.04em;white-space:nowrap}
.status{display:inline-block;padding:4px 8px;border-radius:999px;font-size:10px;font-weight:800;letter-spacing:.04em;border:1px solid var(--line);background:#f4f7fa;color:var(--muted);white-space:nowrap}
.status-active{background:#e9f7ef;border-color:#bfe5ce;color:#166534}
.status-unused{background:#eef4ff;border-color:#cfddf8;color:#1d4ed8}
.status-expired{background:#fff7e6;border-color:#f1d9a7;color:#92400e}
.status-revoked{background:var(--danger-soft);border-color:#f6d4d0;color:var(--danger)}
.pager{display:flex;align-items:center;justify-content:center;gap:16px;padding:14px 18px;border-top:1px solid var(--line);color:var(--muted);font-size:13px}
.newkey{display:flex;align-items:center;justify-content:space-between;gap:14px;margin:0 0 18px;padding:16px 18px;border:1px solid #bfe3df;border-radius:12px;background:var(--accent-soft)}
.newkey code{display:block;margin-top:5px;font-family:"Cascadia Mono",Consolas,monospace;font-size:17px;font-weight:800;color:var(--accent-strong);letter-spacing:.02em;user-select:all}
.error{margin:12px 0 0;color:var(--danger);font-size:13px}
.inline{display:inline}
.actions{white-space:nowrap}
.license-actions{min-width:230px}
.license-actions form{display:inline-block;margin:2px 3px 2px 0}
.license-actions input[type=date]{width:132px;height:30px;padding:0 6px;font-size:11px}
.login-shell{min-height:100vh;display:grid;place-items:center;padding:32px 18px;background:radial-gradient(circle at 15% 10%,rgba(18,107,99,.16),transparent 30%),radial-gradient(circle at 85% 85%,rgba(26,84,160,.12),transparent 34%),var(--bg)}
.login-card{width:min(440px,100%);padding:36px 34px 28px;border:1px solid var(--line);border-radius:20px;background:var(--card);box-shadow:var(--shadow)}
.login-card h1{margin:28px 0 8px;font-size:28px;letter-spacing:-.035em}
.lede{margin:0 0 22px;color:var(--muted);line-height:1.55;font-size:14px}
.field{display:grid;gap:7px;color:var(--muted);font-size:12px;font-weight:700}
.login-card input{margin-bottom:2px}
.login-foot{margin:24px 0 0;padding-top:16px;border-top:1px solid var(--line);color:#8a9aad;font-size:12px}
@media (max-width:820px){
 .summary-grid{grid-template-columns:1fr}
 .topbar{align-items:flex-start;padding:14px 16px}
 .page{padding:18px 14px 30px}
 .topbar-actions{align-items:flex-end;flex-direction:column}
 .newkey{align-items:flex-start;flex-direction:column}
 .login-card{padding:28px 22px 22px}
 .form-grid label{min-width:100%}
}
`

// ============================================================
// Embedded pages
// ============================================================

const headHTML = `{{define "head"}}<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>` + appCSS + `</style>
</head>
<body>
{{end}}`

const navHTML = `{{define "nav"}}
<header class="topbar">
  <div class="brand">
    <span class="brand-mark">C</span>
    <div>
      <div class="eyebrow">CCTP VERIFIER</div>
      <div class="brand-name">Admin Console</div>
    </div>
  </div>
  <div class="topbar-actions">
    <a class="btn ghost {{if eq .Active "notfound"}}active{{end}}" href="/">Missing details</a>
    <a class="btn ghost {{if eq .Active "licenses"}}active{{end}}" href="/licenses">Licences</a>
    <form method="post" action="/logout" class="inline"><button class="btn ghost" type="submit">Sign out</button></form>
  </div>
</header>
{{end}}`

const notFoundHTML = `{{define "notfound"}}
{{template "head" .}}
{{template "nav" .}}
<main class="page">
  <div class="summary-grid">
    <div class="metric"><span>Missing details</span><strong>{{.Total}}</strong><small>Confirmed RECORD NOT FOUND rows</small></div>
    <div class="metric"><span>Showing</span><strong>{{.Showing}}</strong><small>{{if .Rows}}Page {{.Page}} of {{.Pages}}{{else}}No rows{{end}}</small></div>
    <div class="metric"><span>Licence key</span><strong>{{if .LicenseKey}}{{.LicenseKey}}{{else}}All{{end}}</strong><small>{{if .Client}}Station: {{.Client}}{{else}}Filter by key{{end}}</small></div>
  </div>
  <section class="panel">
    <form method="get" action="/" class="toolbar">
      <input class="search" name="q" placeholder="Search caregiver, ID, county, location..." value="{{.Q}}">
      <input class="search" name="client_id" placeholder="Station / client" value="{{.Client}}">
      <input class="search" name="license_key" placeholder="Licence key" value="{{.LicenseKey}}">
      <button class="btn primary" type="submit">Search</button>
      <a class="btn ghost" href="/">Clear</a>
    </form>
    <div class="table-wrap">
      <table>
        <thead><tr>
          <th>Reported</th><th>Station</th><th>Licence key</th><th>Caregiver ID</th><th>Caregiver</th><th>Enrolment No</th>
          <th>County</th><th>Constituency</th><th>Location</th><th>Sub Location</th><th>Result</th>
        </tr></thead>
        <tbody>
        {{range .Rows}}
          <tr title="Report: {{.ReportFile}} ?? Workbook: {{.InputFile}} ?? Device: {{.DeviceID}}">
            <td class="time">{{.CreatedText}}</td>
            <td>{{.ClientID}}</td>
            <td class="mono">{{.LicenseKey}}</td>
            <td class="mono">{{.CaregiverID}}</td>
            <td class="strong">{{.Caregiver}}</td>
            <td>{{.EnrolmentNo}}</td>
            <td>{{.County}}</td>
            <td>{{.Constituency}}</td>
            <td>{{.Location}}</td>
            <td>{{.SubLocation}}</td>
            <td><span class="badge">{{.Status}}</span></td>
          </tr>
        {{else}}
          <tr><td colspan="11" class="empty">No missing-detail records match this view.</td></tr>
        {{end}}
        </tbody>
      </table>
    </div>
    <div class="pager">
      {{if .PrevURL}}<a class="btn" href="{{.PrevURL}}">Previous</a>{{end}}
      <span>Page {{.Page}} of {{.Pages}}</span>
      {{if .NextURL}}<a class="btn" href="{{.NextURL}}">Next</a>{{end}}
    </div>
  </section>
</main>
</body>
</html>
{{end}}`

const licensesHTML = `{{define "licenses"}}
{{template "head" .}}
{{template "nav" .}}
<main class="page">
  <div class="summary-grid">
    <div class="metric"><span>Total keys</span><strong>{{.Total}}</strong><small>Laptop activation keys</small></div>
    <div class="metric"><span>Active</span><strong>{{.ActiveCount}}</strong><small>Activated and valid</small></div>
    <div class="metric"><span>Blocked</span><strong>{{.BlockedCount}}</strong><small>Expired or revoked</small></div>
  </div>
  {{if .NewKey}}
  <div class="newkey">
    <div><div class="eyebrow">NEW LICENCE KEY</div><code id="newkey">{{.NewKey}}</code></div>
    <button class="btn" type="button" onclick="navigator.clipboard.writeText(document.getElementById('newkey').textContent)">Copy key</button>
  </div>
  {{end}}
  {{if .Error}}<p class="error">{{.Error}}</p>{{end}}
  <section class="panel">
    <div class="panel-head"><h2>Generate a licence key</h2><p class="muted">The first laptop that activates a key is bound to it. If that laptop is reinstalled or replaced, press Reset GUID.</p></div>
    <form method="post" action="/licenses/create" class="form-grid" autocomplete="off">
      <label>Owner name<input type="text" name="owner_name" placeholder="Officer / station" required></label>
      <label>Expiry date (optional)<input type="date" name="expires_at"></label>
      <button class="btn primary" type="submit">Generate key</button>
    </form>
  </section>
  <section class="panel">
    <div class="table-wrap">
      <table>
        <thead><tr>
          <th>Licence key</th><th>Owner</th><th>Credits</th><th>Status</th><th>Device</th>
          <th>Activated</th><th>Expires</th><th>Last verified</th><th>Actions</th>
        </tr></thead>
        <tbody>
        {{range .Rows}}
          <tr>
            <td class="key"><code>{{.Key}}</code></td>
            <td>{{.Owner}}</td>
            <td class="credits">
              <form method="post" action="/licenses/credits">
                <input type="hidden" name="id" value="{{.ID}}">
                <input type="number" min="0" name="limit" value="{{if .Limit}}{{.Limit}}{{end}}" placeholder="unlimited" style="width:96px">
                <button class="btn small" type="submit">Save</button>
              </form>
              <div class="muted">{{.Used}} used{{if .Limit}} / {{.Limit}}{{end}}</div>
            </td>
            <td><span class="status {{.StatusClass}}">{{.Status}}</span></td>
            <td class="mono" title="{{.Device}}">{{.Device}}</td>
            <td class="time">{{.ActivatedText}}</td>
            <td class="time">{{.ExpiresText}}</td>
            <td class="time">{{.LastVerifiedText}}</td>
            <td class="license-actions">
              {{if .Revoked}}
              <form method="post" action="/licenses/restore"><input type="hidden" name="id" value="{{.ID}}"><button class="btn small" type="submit">Restore</button></form>
              {{else}}
              <form method="post" action="/licenses/revoke"><input type="hidden" name="id" value="{{.ID}}"><button class="btn small danger" type="submit">Revoke</button></form>
              {{end}}
              <a class="btn small" href="/?license_key={{.Key}}">Missing</a>
              <form method="post" action="/licenses/expiry"><input type="hidden" name="id" value="{{.ID}}"><input type="date" name="expires_at" value="{{.ExpiresDate}}"><button class="btn small" type="submit">Save expiry</button></form>
              <form method="post" action="/licenses/reset-device" onsubmit="return confirm('Reset the device binding for this key? The old laptop stops working and this key can be activated on the new one. Credits, expiry and missing-detail history are kept.');"><input type="hidden" name="id" value="{{.ID}}"><button class="btn small" type="submit">Reset GUID</button></form>
              <form method="post" action="/licenses/delete" onsubmit="return confirm('Delete this licence key permanently?');"><input type="hidden" name="id" value="{{.ID}}"><button class="btn small danger" type="submit">Delete</button></form>
            </td>
          </tr>
        {{else}}
          <tr><td colspan="9" class="empty">No licence keys have been generated yet.</td></tr>
        {{end}}
        </tbody>
      </table>
    </div>
  </section>
</main>
</body>
</html>
{{end}}`

const loginHTML = `{{define "login"}}
{{template "head" .}}
<div class="login-shell">
  <div class="login-card">
    <div class="brand">
      <span class="brand-mark">C</span>
      <div><div class="eyebrow">CCTP VERIFIER</div><div class="brand-name">Admin Console</div></div>
    </div>
    <h1>Admin access</h1>
    <p class="lede">Confirmed details that were not found in the system are recorded here silently by the verifier.</p>
    {{if .Error}}<p class="error">Incorrect password. Try again.</p>{{end}}
    <form method="post" action="/login" autocomplete="off">
      <label class="field">Admin password<input type="password" name="password" placeholder="Enter dashboard password" required autofocus></label>
      <button class="btn primary wide" type="submit">Sign in</button>
    </form>
    <p class="login-foot">Protected admin area</p>
  </div>
</div>
</body>
</html>
{{end}}`

var pageTemplates = template.Must(template.New("root").Parse(headHTML + navHTML + notFoundHTML + licensesHTML + loginHTML))

// ============================================================
// Page data
// ============================================================

type notFoundRow struct {
	CreatedText  string
	ClientID     string
	LicenseKey   string
	DeviceID     string
	ReportFile   string
	InputFile    string
	EnrolmentNo  string
	Caregiver    string
	CaregiverID  string
	County       string
	Constituency string
	Location     string
	SubLocation  string
	Status       string
}

type notFoundPageData struct {
	Title      string
	Active     string
	Rows       []notFoundRow
	Total      int
	Showing    string
	Page       int
	Pages      int
	Q          string
	Client     string
	LicenseKey string
	PrevURL    string
	NextURL    string
}

type licenseRowData struct {
	ID               int64
	Key              string
	Owner            string
	Status           string
	StatusClass      string
	Device           string
	Revoked          bool
	ActivatedText    string
	ExpiresText      string
	ExpiresDate      string
	LastVerifiedText string
	Limit            int
	Used             int
}

type licensePageData struct {
	Title        string
	Active       string
	Rows         []licenseRowData
	Total        int
	ActiveCount  int
	BlockedCount int
	NewKey       string
	Error        string
}

type loginPageData struct {
	Title string
	Error bool
}

// ============================================================
// Rendering
// ============================================================

func render(w http.ResponseWriter, name string, data interface{}) {
	var buf bytes.Buffer
	if err := pageTemplates.ExecuteTemplate(&buf, name, data); err != nil {
		log.Printf("template %s: %v", name, err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	_, _ = w.Write(buf.Bytes())
}

func showLogin(w http.ResponseWriter, hasError bool) {
	render(w, "login", loginPageData{Title: "CCTP Admin Login", Error: hasError})
}

// ============================================================
// Main
// ============================================================

func main() {
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dbURL == "" {
		log.Fatal("DATABASE_URL environment variable is not set")
	}
	adminPassword = os.Getenv("ADMIN_PASSWORD")
	if adminPassword == "" {
		log.Fatal("ADMIN_PASSWORD environment variable is not set")
	}
	secretKey = os.Getenv("INGEST_SECRET")
	if secretKey == "" {
		log.Fatal("INGEST_SECRET environment variable is not set")
	}
	sessionSecret = []byte(secretKey + "|cctp-admin-session")

	cfg, err := pgxpool.ParseConfig(dbURL)
	if err != nil {
		log.Fatalf("Invalid DATABASE_URL: %v", err)
	}
	// Supabase's transaction pooler shares backend connections between clients.
	cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	db, err = pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		log.Fatalf("Could not connect to database: %v", err)
	}
	defer db.Close()
	pingCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	err = db.Ping(pingCtx)
	cancel()
	if err != nil {
		log.Fatalf("Database ping failed: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", handleNotFound)
	mux.HandleFunc("/licenses", handleLicenses)
	mux.HandleFunc("/licenses/create", handleCreateLicense)
	mux.HandleFunc("/licenses/credits", handleLicenseCredits)
	mux.HandleFunc("/licenses/revoke", licenseActionHandler("revoke"))
	mux.HandleFunc("/licenses/restore", licenseActionHandler("restore"))
	mux.HandleFunc("/licenses/delete", licenseActionHandler("delete"))
	mux.HandleFunc("/licenses/expiry", licenseActionHandler("expiry"))
	mux.HandleFunc("/licenses/reset-device", licenseActionHandler("reset-device"))
	mux.HandleFunc("/login", handleLogin)
	mux.HandleFunc("/logout", handleLogout)
	mux.HandleFunc("/api/not-found", handleIngest)
	mux.HandleFunc("/api/license/activate", handleLicenseActivate)
	mux.HandleFunc("/api/license/verify", handleLicenseVerify)
	mux.HandleFunc("/api/license/usage", handleLicenseUsage)
	mux.HandleFunc("/api/license/quota", handleLicenseQuota)

	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8080"
	}
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           recoverHandler(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("CCTP not-found/admin server listening on :%s", port)
	log.Fatal(srv.ListenAndServe())
}

func recoverHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("panic: %v", rec)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// ============================================================
// Admin session
// ============================================================

func makeSession() string {
	exp := time.Now().Add(sessionHours * time.Hour).Unix()
	payload := strconv.FormatInt(exp, 10)
	mac := hmac.New(sha256.New, sessionSecret)
	mac.Write([]byte(payload))
	return payload + "." + hex.EncodeToString(mac.Sum(nil))
}

func validSession(r *http.Request) bool {
	c, err := r.Cookie("admin_session")
	if err != nil {
		return false
	}
	parts := strings.SplitN(c.Value, ".", 2)
	if len(parts) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	mac := hmac.New(sha256.New, sessionSecret)
	mac.Write([]byte(parts[0]))
	want := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(want), []byte(parts[1])) == 1
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("password")), []byte(adminPassword)) == 1 {
		http.SetCookie(w, &http.Cookie{
			Name:     "admin_session",
			Value:    makeSession(),
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
			MaxAge:   sessionHours * 3600,
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/?error=1", http.StatusSeeOther)
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "admin_session", Value: "", Path: "/", HttpOnly: true, MaxAge: -1})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ============================================================
// Missing-detail dashboard
// ============================================================

func handleNotFound(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if !validSession(r) {
		showLogin(w, r.URL.Query().Get("error") == "1")
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	client := strings.TrimSpace(r.URL.Query().Get("client_id"))
	licenseKey := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("license_key")))
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	data, err := loadNotFoundPage(q, client, licenseKey, page)
	if err != nil {
		log.Printf("missing-detail query: %v", err)
		http.Error(w, "Could not load records", http.StatusInternalServerError)
		return
	}
	render(w, "notfound", data)
}

func loadNotFoundPage(q, client, licenseKey string, page int) (notFoundPageData, error) {
	if len(q) > 100 {
		q = q[:100]
	}
	if len(client) > 100 {
		client = client[:100]
	}
	if len(licenseKey) > 120 {
		licenseKey = licenseKey[:120]
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	where := `WHERE ($1='' OR caregiver_id ILIKE '%'||$1||'%' OR caregiver ILIKE '%'||$1||'%' OR
		enrolment_no ILIKE '%'||$1||'%' OR county ILIKE '%'||$1||'%' OR constituency ILIKE '%'||$1||'%' OR
		location ILIKE '%'||$1||'%' OR sub_location ILIKE '%'||$1||'%' OR client_id ILIKE '%'||$1||'%' OR
		license_key ILIKE '%'||$1||'%' OR device_id ILIKE '%'||$1||'%' OR report_file ILIKE '%'||$1||'%')
		AND ($2='' OR client_id=$2)
		AND ($3='' OR license_key=$3)`

	var total int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM cctp_not_found `+where, q, client, licenseKey).Scan(&total); err != nil {
		return notFoundPageData{}, err
	}
	pages := (total + pageSize - 1) / pageSize
	if pages < 1 {
		pages = 1
	}
	if page > pages {
		page = pages
	}
	offset := (page - 1) * pageSize

	rows, err := db.Query(ctx, `
		SELECT id, created_at, client_id, license_key, device_id, report_file, input_file,
		       enrolment_no, caregiver, caregiver_id, county, constituency, location, sub_location, status
		FROM cctp_not_found `+where+`
		ORDER BY created_at DESC
		LIMIT $4 OFFSET $5`, q, client, licenseKey, pageSize, offset)
	if err != nil {
		return notFoundPageData{}, err
	}
	defer rows.Close()

	var list []notFoundRow
	for rows.Next() {
		var id int64
		var created time.Time
		var rec notFoundRow
		if err := rows.Scan(&id, &created, &rec.ClientID, &rec.LicenseKey, &rec.DeviceID, &rec.ReportFile, &rec.InputFile,
			&rec.EnrolmentNo, &rec.Caregiver, &rec.CaregiverID, &rec.County, &rec.Constituency,
			&rec.Location, &rec.SubLocation, &rec.Status); err != nil {
			return notFoundPageData{}, err
		}
		rec.CreatedText = created.Format("2006-01-02 15:04")
		list = append(list, rec)
	}
	if err := rows.Err(); err != nil {
		return notFoundPageData{}, err
	}

	showing := "0"
	if total > 0 {
		end := offset + len(list)
		showing = fmt.Sprintf("%d-%d", offset+1, end)
	}
	data := notFoundPageData{
		Title:      "CCTP Not-Found Monitor",
		Active:     "notfound",
		Rows:       list,
		Total:      total,
		Showing:    showing,
		Page:       page,
		Pages:      pages,
		Q:          q,
		Client:     client,
		LicenseKey: licenseKey,
	}
	if page > 1 {
		data.PrevURL = pageURL(q, client, licenseKey, page-1)
	}
	if page < pages {
		data.NextURL = pageURL(q, client, licenseKey, page+1)
	}
	return data, nil
}

func pageURL(q, client, licenseKey string, page int) string {
	v := url.Values{}
	if q != "" {
		v.Set("q", q)
	}
	if client != "" {
		v.Set("client_id", client)
	}
	if licenseKey != "" {
		v.Set("license_key", licenseKey)
	}
	v.Set("page", strconv.Itoa(page))
	return "/?" + v.Encode()
}

// ============================================================
// Ingest API
// ============================================================

func clean(s string, max int) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\x00", "")
	if len(s) > max {
		s = s[:max]
	}
	return s
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func handleIngest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		ClientID      string `json:"client_id"`
		ReportFile    string `json:"report_file"`
		InputFile     string `json:"input_file"`
		RowNumber     int    `json:"row_number"`
		EnrolmentNo   string `json:"enrolment_no"`
		Caregiver     string `json:"caregiver"`
		CaregiverID   string `json:"caregiver_id"`
		Sex           string `json:"sex"`
		DOB           string `json:"dob"`
		County        string `json:"county"`
		Constituency  string `json:"constituency"`
		Location      string `json:"location"`
		SubLocation   string `json:"sub_location"`
		ClientVersion string `json:"client_version"`
		LicenseKey    string `json:"license_key"`
		DeviceID      string `json:"device_id"`
		Token         string `json:"token"`
		DedupeKey     string `json:"dedupe_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body."})
		return
	}
	caregiverID := clean(body.CaregiverID, 120)
	if caregiverID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "caregiver_id is required."})
		return
	}
	clientID := clean(body.ClientID, 160)
	if clientID == "" {
		clientID = "unknown"
	}
	reportFile := clean(body.ReportFile, 240)
	licenseKey := normalizeKey(body.LicenseKey)
	deviceID := clean(body.DeviceID, 220)
	if licenseKey == "" || deviceID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "license_key and device_id are required."})
		return
	}
	dedupe := clean(body.DedupeKey, 500)
	if dedupe == "" {
		dedupe = clientID + "|" + licenseKey + "|" + reportFile + "|" + caregiverID
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	var revoked bool
	var expires *time.Time
	var boundDevice string
	err := db.QueryRow(ctx, `
		SELECT revoked, expires_at, device_id FROM cctp_licenses WHERE license_key=$1`, licenseKey).
		Scan(&revoked, &expires, &boundDevice)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "The licence key is not active."})
		return
	}
	if err != nil {
		log.Printf("missing-detail licence lookup: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Could not validate the licence."})
		return
	}
	if revoked || (expires != nil && !expires.After(time.Now())) || boundDevice != deviceID {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "The licence key is not active on this device."})
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(body.Token)), []byte(licenseToken(deviceID))) != 1 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "The licence token is invalid."})
		return
	}

	_, err = db.Exec(ctx, `
		INSERT INTO cctp_not_found
		(client_id, report_file, input_file, row_number, enrolment_no, caregiver, caregiver_id,
		 sex, dob, county, constituency, location, sub_location, status, client_version,
		 license_key, device_id, dedupe_key)
		VALUES ($1,$2,$3,NULLIF($4,0),$5,$6,$7,$8,$9,$10,$11,$12,$13,'RECORD NOT FOUND',$14,$15,$16,$17)
		ON CONFLICT (dedupe_key) DO NOTHING`,
		clientID, reportFile, clean(body.InputFile, 240), body.RowNumber,
		clean(body.EnrolmentNo, 120), clean(body.Caregiver, 240), caregiverID,
		clean(body.Sex, 40), clean(body.DOB, 80), clean(body.County, 160),
		clean(body.Constituency, 160), clean(body.Location, 200), clean(body.SubLocation, 200),
		clean(body.ClientVersion, 80), licenseKey, deviceID, dedupe)
	if err != nil {
		log.Printf("not-found insert: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Could not record the missing detail."})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ============================================================
// Licence API
// ============================================================

type licenceRow struct {
	ID        int64
	Revoked   bool
	ExpiresAt *time.Time
	DeviceID  string
}

func normalizeKey(k string) string {
	return strings.ToUpper(clean(k, 120))
}

func licenseToken(device string) string {
	mac := hmac.New(sha256.New, []byte(secretKey))
	_, _ = mac.Write([]byte("cctp-license|" + normalizeDevice(device)))
	return hex.EncodeToString(mac.Sum(nil))
}

func normalizeDevice(d string) string {
	return clean(d, 220)
}

func findLicence(ctx context.Context, key string) (*licenceRow, error) {
	var row licenceRow
	err := db.QueryRow(ctx, `
		SELECT id, revoked, expires_at, device_id
		FROM cctp_licenses WHERE license_key=$1`, key).
		Scan(&row.ID, &row.Revoked, &row.ExpiresAt, &row.DeviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

func licenceExpired(row *licenceRow) bool {
	return row != nil && row.ExpiresAt != nil && !row.ExpiresAt.After(time.Now())
}

func handleLicenseActivate(w http.ResponseWriter, r *http.Request) {
	handleLicenseCall(w, r, true)
}

func handleLicenseVerify(w http.ResponseWriter, r *http.Request) {
	handleLicenseCall(w, r, false)
}

func handleLicenseCall(w http.ResponseWriter, r *http.Request, activate bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		Key      string `json:"key"`
		DeviceID string `json:"device_id"`
		Token    string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body."})
		return
	}
	key := normalizeKey(body.Key)
	device := normalizeDevice(body.DeviceID)
	if key == "" || device == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "key and device_id are required."})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	row, err := findLicence(ctx, key)
	if err != nil {
		log.Printf("licence lookup: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Licence service is unavailable."})
		return
	}
	status := "ok"
	switch {
	case row == nil:
		status = "invalid"
	case row.Revoked:
		status = "revoked"
	case licenceExpired(row):
		status = "expired"
	case row.DeviceID != "" && row.DeviceID != device:
		status = "used"
	}
	if status == "ok" && !activate && row.DeviceID == "" {
		// A key that has never been activated cannot pass /verify.
		status = "used"
	}
	if status != "ok" {
		writeJSON(w, http.StatusForbidden, map[string]string{"status": status})
		return
	}
	if !activate && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(body.Token)), []byte(licenseToken(device))) != 1 {
		writeJSON(w, http.StatusForbidden, map[string]string{"status": "invalid"})
		return
	}
	if activate && row.DeviceID == "" {
		tag, err := db.Exec(ctx, `
			UPDATE cctp_licenses
			SET device_id=$1, activated_at=NOW(), last_verified_at=NOW()
			WHERE id=$2 AND device_id=''`, device, row.ID)
		if err != nil {
			log.Printf("licence activation: %v", err)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Licence service is unavailable."})
			return
		}
		if tag.RowsAffected() == 0 {
			writeJSON(w, http.StatusForbidden, map[string]string{"status": "used"})
			return
		}
		row.DeviceID = device
	}
	var expires interface{}
	if row.ExpiresAt != nil {
		expires = row.ExpiresAt.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "expires_at": expires, "token": licenseToken(device)})
}

// licenceVerify checks the key/device/token triple used by the licence API.
// status is "" when the licence is valid, otherwise the refusal status.
func licenceVerify(ctx context.Context, key, device, token string) (*licenceRow, string, error) {
	row, err := findLicence(ctx, key)
	if err != nil {
		return nil, "", err
	}
	switch {
	case row == nil:
		return nil, "invalid", nil
	case row.Revoked:
		return nil, "revoked", nil
	case licenceExpired(row):
		return nil, "expired", nil
	case row.DeviceID == "" || row.DeviceID != device:
		return nil, "used", nil
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(token)), []byte(licenseToken(device))) != 1 {
		return nil, "invalid", nil
	}
	return row, "", nil
}

// handleLicenseUsage records how many caregiver IDs a run is about to check.
// Same credit rules as the Odibets licence server: NULL acc_limit = unlimited;
// a number refuses the run once that allowance is used up. The licence row is
// locked for the whole check so two windows cannot both slip under the limit.
func handleLicenseUsage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		Key      string `json:"key"`
		DeviceID string `json:"device_id"`
		Token    string `json:"token"`
		Accounts int    `json:"accounts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body."})
		return
	}
	key := normalizeKey(body.Key)
	device := normalizeDevice(body.DeviceID)
	if key == "" || device == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "key and device_id are required."})
		return
	}
	if body.Accounts < 0 {
		body.Accounts = 0
	}
	if body.Accounts > 100000 {
		body.Accounts = 100000
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if _, status, err := licenceVerify(ctx, key, device, body.Token); err != nil {
		log.Printf("licence usage verify: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Licence service is unavailable."})
		return
	} else if status != "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"status": status})
		return
	}

	tx, err := db.Begin(ctx)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Licence service is unavailable."})
		return
	}
	defer tx.Rollback(ctx)

	var accLimit *int
	var resetAt *time.Time
	if err := tx.QueryRow(ctx,
		`SELECT acc_limit, credit_reset_at FROM cctp_licenses WHERE license_key=$1 FOR UPDATE`, key).
		Scan(&accLimit, &resetAt); err != nil {
		log.Printf("licence usage lock: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Licence service is unavailable."})
		return
	}
	if accLimit != nil && *accLimit > 0 {
		var used int
		if err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(accounts),0) FROM cctp_runs
			WHERE license_key=$1 AND at >= COALESCE($2::timestamptz, '1970-01-01')`, key, resetAt).Scan(&used); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Licence service is unavailable."})
			return
		}
		if used >= *accLimit {
			writeJSON(w, http.StatusPaymentRequired, map[string]interface{}{
				"status": "limit", "used": used, "limit": *accLimit, "error": "Account limit reached."})
			return
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cctp_runs (license_key, at, accounts) VALUES ($1, NOW(), $2)`,
		key, body.Accounts); err != nil {
		log.Printf("licence usage insert: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Licence service is unavailable."})
		return
	}
	if err := tx.Commit(ctx); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Licence service is unavailable."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleLicenseQuota tells the verifier how much of the allowance is used.
func handleLicenseQuota(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		Key      string `json:"key"`
		DeviceID string `json:"device_id"`
		Token    string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body."})
		return
	}
	key := normalizeKey(body.Key)
	device := normalizeDevice(body.DeviceID)
	if key == "" || device == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "key and device_id are required."})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if _, status, err := licenceVerify(ctx, key, device, body.Token); err != nil {
		log.Printf("licence quota verify: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Licence service is unavailable."})
		return
	} else if status != "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"status": status})
		return
	}
	var accLimit *int
	var resetAt *time.Time
	if err := db.QueryRow(ctx,
		`SELECT acc_limit, credit_reset_at FROM cctp_licenses WHERE license_key=$1`, key).
		Scan(&accLimit, &resetAt); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Licence service is unavailable."})
		return
	}
	var used int
	if err := db.QueryRow(ctx, `SELECT COALESCE(SUM(accounts),0) FROM cctp_runs
		WHERE license_key=$1 AND at >= COALESCE($2::timestamptz, '1970-01-01')`, key, resetAt).Scan(&used); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Licence service is unavailable."})
		return
	}
	lim := 0
	if accLimit != nil {
		lim = *accLimit
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "used": used, "limit": lim})
}

// ============================================================
// Licence admin
// ============================================================

func licenceStatus(revoked bool, expires *time.Time, device string) (string, string) {
	switch {
	case revoked:
		return "Revoked", "status-revoked"
	case expires != nil && !expires.After(time.Now()):
		return "Expired", "status-expired"
	case device == "":
		return "Unused", "status-unused"
	default:
		return "Active", "status-active"
	}
}

func timeText(t *time.Time) string {
	if t == nil {
		return "???"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func loadLicencePageData(newKey, errMsg string) (licensePageData, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := db.Query(ctx, `
		SELECT l.id, l.license_key, l.owner_name, l.device_id, l.activated_at, l.expires_at,
		       l.revoked, l.last_verified_at, l.acc_limit,
		       COALESCE((SELECT SUM(r.accounts) FROM cctp_runs r
		                  WHERE r.license_key = l.license_key
		                    AND r.at >= COALESCE(l.credit_reset_at, '1970-01-01'::timestamptz)), 0)
		FROM cctp_licenses l ORDER BY l.created_at DESC LIMIT 500`)
	if err != nil {
		return licensePageData{}, err
	}
	defer rows.Close()
	data := licensePageData{Title: "CCTP Licences", Active: "licenses", NewKey: newKey, Error: errMsg}
	for rows.Next() {
		var id int64
		var key, owner, device string
		var activated, expires, verified *time.Time
		var revoked bool
		var accLimit *int
		var used int
		if err := rows.Scan(&id, &key, &owner, &device, &activated, &expires, &revoked, &verified, &accLimit, &used); err != nil {
			return licensePageData{}, err
		}
		status, class := licenceStatus(revoked, expires, device)
		row := licenseRowData{
			ID:               id,
			Key:              key,
			Owner:            owner,
			Status:           status,
			StatusClass:      class,
			Device:           device,
			Revoked:          revoked,
			ActivatedText:    timeText(activated),
			ExpiresText:      "No expiry",
			LastVerifiedText: timeText(verified),
			Used:             used,
		}
		if accLimit != nil {
			row.Limit = *accLimit
		}
		if expires != nil {
			row.ExpiresText = expires.Local().Format("2006-01-02 15:04")
			row.ExpiresDate = expires.UTC().Format("2006-01-02")
		}
		data.Rows = append(data.Rows, row)
		data.Total++
		if class == "status-active" {
			data.ActiveCount++
		}
		if revoked || class == "status-expired" {
			data.BlockedCount++
		}
	}
	if err := rows.Err(); err != nil {
		return licensePageData{}, err
	}
	return data, nil
}

func handleLicenses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !validSession(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	data, err := loadLicencePageData("", "")
	if err != nil {
		log.Printf("licence list: %v", err)
		http.Error(w, "Could not load licences", http.StatusInternalServerError)
		return
	}
	render(w, "licenses", data)
}

func parseExpiryForm(value string) (*time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	t, err := time.Parse("2006-01-02", value)
	if err != nil {
		return nil, err
	}
	end := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, time.UTC)
	return &end, nil
}

func generateLicenceKey() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	chars := make([]byte, 16)
	for i := range chars {
		chars[i] = keyAlphabet[int(b[i])%len(keyAlphabet)]
	}
	return fmt.Sprintf("CCTP-%s-%s-%s-%s", chars[0:4], chars[4:8], chars[8:12], chars[12:16])
}

func handleCreateLicense(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !validSession(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	_ = r.ParseForm()
	owner := clean(r.FormValue("owner_name"), 160)
	expires, err := parseExpiryForm(r.FormValue("expires_at"))
	if err != nil {
		data, _ := loadLicencePageData("", "Invalid expiry date.")
		render(w, "licenses", data)
		return
	}
	key := generateLicenceKey()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	_, err = db.Exec(ctx, `
		INSERT INTO cctp_licenses (license_key, owner_name, expires_at)
		VALUES ($1,$2,$3)`, key, owner, expires)
	if err != nil {
		log.Printf("licence create: %v", err)
		data, _ := loadLicencePageData("", "Could not create the licence.")
		render(w, "licenses", data)
		return
	}
	data, err := loadLicencePageData(key, "")
	if err != nil {
		log.Printf("licence list after create: %v", err)
		http.Error(w, "Licence created, but the page could not reload.", http.StatusInternalServerError)
		return
	}
	render(w, "licenses", data)
}

func licenseActionHandler(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !validSession(r) {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		_ = r.ParseForm()
		id, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
		if err != nil || id <= 0 {
			http.Error(w, "Invalid licence id", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		var execErr error
		switch kind {
		case "revoke":
			_, execErr = db.Exec(ctx, `UPDATE cctp_licenses SET revoked=true, revoked_at=NOW() WHERE id=$1`, id)
		case "restore":
			_, execErr = db.Exec(ctx, `UPDATE cctp_licenses SET revoked=false, revoked_at=NULL WHERE id=$1`, id)
		case "delete":
			_, execErr = db.Exec(ctx, `DELETE FROM cctp_licenses WHERE id=$1`, id)
		case "expiry":
			expires, err := parseExpiryForm(r.FormValue("expires_at"))
			if err != nil {
				http.Error(w, "Invalid expiry date", http.StatusBadRequest)
				return
			}
			_, execErr = db.Exec(ctx, `UPDATE cctp_licenses SET expires_at=$1 WHERE id=$2`, expires, id)
		case "reset-device":
			// unbind the laptop so the same key can activate again after Windows
			// was reinstalled; credits, expiry and history stay untouched
			_, execErr = db.Exec(ctx, `UPDATE cctp_licenses SET device_id='', activated_at=NULL, last_verified_at=NULL WHERE id=$1`, id)
		}
		if execErr != nil {
			log.Printf("licence %s: %v", kind, execErr)
			http.Error(w, "Could not update the licence", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/licenses", http.StatusSeeOther)
	}
}

// handleLicenseCredits stores the allowance (acc_limit) for a key. Empty or 0
// means unlimited. Changing the number starts a fresh counting window; saving
// the same number again must NOT reset it (that would hand out free credits).
func handleLicenseCredits(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !validSession(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	_ = r.ParseForm()
	id, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "Invalid licence id", http.StatusBadRequest)
		return
	}
	raw := strings.TrimSpace(r.FormValue("limit"))
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if raw == "" {
		if _, err := db.Exec(ctx, `UPDATE cctp_licenses SET acc_limit=NULL WHERE id=$1`, id); err != nil {
			http.Error(w, "Could not update the credits", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/licenses", http.StatusSeeOther)
		return
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		http.Error(w, "Credits must be a number", http.StatusBadRequest)
		return
	}
	if n == 0 {
		if _, err := db.Exec(ctx, `UPDATE cctp_licenses SET acc_limit=NULL WHERE id=$1`, id); err != nil {
			http.Error(w, "Could not update the credits", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/licenses", http.StatusSeeOther)
		return
	}
	if n > 1000000000 {
		http.Error(w, "That number is too large", http.StatusBadRequest)
		return
	}
	if _, err := db.Exec(ctx, `
		UPDATE cctp_licenses
		   SET acc_limit = $1,
		       credit_reset_at = CASE
		           WHEN acc_limit IS DISTINCT FROM $1::integer THEN NOW()
		           ELSE credit_reset_at
		       END
		 WHERE id = $2`, n, id); err != nil {
		log.Printf("licence credits: %v", err)
		http.Error(w, "Could not update the credits", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/licenses", http.StatusSeeOther)
}
