package main

import (
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/goftp/server"
	"golang.org/x/net/webdav"
)

// Runner 持有三类服务的运行态。Start/Stop 在同一把锁里串行化，
// 避免连点「启动」把端口占两次。日志通过返回值交给界面，不在锁内回调 UI。
type Runner struct {
	mu      sync.Mutex
	cfg     *Config
	ftpSrv  *server.Server
	ftpLn   net.Listener
	davSrv  *http.Server
	davLn   net.Listener
	smbSrv  *SMB2Server
	running bool
}

func NewRunner() *Runner { return &Runner{} }

func (r *Runner) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running
}

// Start 逐项起服务。单个协议失败不阻断其他协议，失败原因随日志一起返回。
func (r *Runner) Start(cfg *Config) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {
		return nil, errors.New("服务已在运行")
	}
	info, err := os.Stat(cfg.Root)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("共享目录不可用：%s", cfg.Root)
	}

	var notes []string
	var problems []string
	r.cfg = cfg

	if cfg.EnableFTP {
		if err := r.startFTP(cfg); err != nil {
			problems = append(problems, "FTP 启动失败："+err.Error())
		} else {
			notes = append(notes, fmt.Sprintf("FTP 已启动 %s:%d（账号 %s）", cfg.ListenIP, cfg.FTPPort, cfg.User))
		}
	}
	if cfg.EnableDAV {
		if err := r.startDAV(cfg); err != nil {
			problems = append(problems, "WebDAV 启动失败："+err.Error())
		} else {
			notes = append(notes, fmt.Sprintf("WebDAV 已启动 %s:%d", cfg.ListenIP, cfg.DAVPort))
		}
	}
	if cfg.EnableSMB {
		if err := r.startSMB(cfg, &notes); err != nil {
			problems = append(problems, "SMB 启动失败："+err.Error())
		}
	}

	r.running = r.ftpLn != nil || r.davLn != nil || r.smbSrv != nil
	if !r.running {
		return notes, errors.New(strings.Join(problems, "；"))
	}
	notes = append(notes, problems...)
	return notes, nil
}

func (r *Runner) startFTP(cfg *Config) error {
	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.ListenIP, fmt.Sprint(cfg.FTPPort)))
	if err != nil {
		return err
	}
	srv := server.NewServer(&server.ServerOpts{
		Factory:        &ftpFactory{root: cfg.Root, readOnly: cfg.ReadOnly},
		Auth:           &ftpAuth{user: cfg.User, pass: cfg.Pass},
		Name:           "ShareDock",
		Hostname:       cfg.ListenIP,
		Port:           cfg.FTPPort,
		PublicIp:       publicIPFor(cfg.ListenIP),
		PassivePorts:   fmt.Sprintf("%d-%d", cfg.PasvFrom, cfg.PasvTo),
		WelcomeMessage: "ShareDock FTP ready",
		Logger:         &server.DiscardLogger{},
	})
	r.ftpSrv, r.ftpLn = srv, ln
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, server.ErrServerClosed) {
			// 服务异常退出后把监听清掉，界面上的「运行中」才不会骗人
			r.mu.Lock()
			r.ftpLn = nil
			r.mu.Unlock()
		}
	}()
	return nil
}

func (r *Runner) startDAV(cfg *Config) error {
	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.ListenIP, fmt.Sprint(cfg.DAVPort)))
	if err != nil {
		return err
	}
	handler := &webdav.Handler{
		Prefix:     "/",
		FileSystem: webdav.Dir(cfg.Root),
		LockSystem: webdav.NewMemLS(),
	}
	root := cfg.Root
	readOnly := cfg.ReadOnly
	user, pass := cfg.User, cfg.Pass

	mux := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !basicAuthOK(req, user, pass) {
			w.Header().Set("WWW-Authenticate", `Basic realm="ShareDock"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if readOnly && isWriteMethod(req.Method) {
			http.Error(w, "read-only: ShareDock 当前为只读模式", http.StatusForbidden)
			return
		}
		// 浏览器/资源管理器直接 GET 目录时给一份 HTML 目录页，方便人肉确认共享是否通
		if req.Method == http.MethodGet || req.Method == http.MethodHead {
			if serveBrowse(w, req, root) {
				return
			}
		}
		handler.ServeHTTP(w, req)
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 20 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	r.davSrv, r.davLn = srv, ln
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			r.mu.Lock()
			r.davLn = nil
			r.mu.Unlock()
		}
	}()
	return nil
}

func (r *Runner) startSMB(cfg *Config, notes *[]string) error {
	srv := newSMB2Server(cfg.Root, cfg.User, cfg.Pass, cfg.SMBName, cfg.ReadOnly, hostName())
	if err := srv.Listen(net.JoinHostPort(cfg.ListenIP, fmt.Sprint(cfg.SMBPort))); err != nil {
		return fmt.Errorf("SMB 端口 %d 启动失败：%w", cfg.SMBPort, err)
	}
	r.smbSrv = srv
	*notes = append(*notes, fmt.Sprintf("SMB 已启动 %s（共享名 %s，账号 %s）", srv.Addr(), cfg.SMBName, cfg.User))
	return nil
}

// Stop 关闭所有服务。
func (r *Runner) Stop() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var notes []string
	if r.davSrv != nil {
		_ = r.davSrv.Close()
		r.davSrv, r.davLn = nil, nil
		notes = append(notes, "WebDAV 已停止")
	}
	if r.ftpSrv != nil {
		_ = r.ftpSrv.Shutdown()
		r.ftpSrv, r.ftpLn = nil, nil
		notes = append(notes, "FTP 已停止")
	}
	if r.smbSrv != nil {
		_ = r.smbSrv.Close()
		r.smbSrv = nil
		notes = append(notes, "SMB 已停止")
	}
	r.running = false
	return notes
}

// Addresses 生成给用户抄的访问串。
func (r *Runner) Addresses(cfg *Config) []string {
	var out []string
	ip := primaryIPv4()
	if cfg.EnableFTP {
		out = append(out, fmt.Sprintf("FTP  ftp://%s:%d/", ip, cfg.FTPPort))
	}
	if cfg.EnableDAV {
		out = append(out, fmt.Sprintf("WebDAV  http://%s:%d/", ip, cfg.DAVPort))
	}
	if cfg.EnableSMB {
		unc := fmt.Sprintf(`\\%s\%s`, ip, cfg.SMBName)
		if cfg.SMBPort != 445 {
			unc = fmt.Sprintf(`\\%s:%d\%s`, ip, cfg.SMBPort, cfg.SMBName)
		}
		out = append(out, "SMB  "+unc)
	}
	if len(out) == 0 {
		out = append(out, "未启用任何协议")
	}
	return out
}

func isWriteMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions, "PROPFIND", "LOCK", "UNLOCK":
		return false
	}
	return true
}

func basicAuthOK(req *http.Request, user, pass string) bool {
	u, p, ok := req.BasicAuth()
	return ok && u == user && p == pass
}

func publicIPFor(listenIP string) string {
	if listenIP == "" || listenIP == "0.0.0.0" || listenIP == "::" {
		return ""
	}
	return listenIP
}

func loopbackFor(listenIP string) string {
	if listenIP == "" || listenIP == "0.0.0.0" || listenIP == "::" {
		return "127.0.0.1"
	}
	return listenIP
}

// serveBrowse 处理 GET 目录：返回 HTML 目录页；不是目录就交给 WebDAV handler。
func serveBrowse(w http.ResponseWriter, req *http.Request, root string) bool {
	full, err := safeJoin(root, req.URL.Path)
	if err != nil {
		return false
	}
	info, err := os.Stat(full)
	if err != nil || !info.IsDir() {
		return false
	}
	entries, err := os.ReadDir(full)
	if err != nil {
		return false
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir() != entries[j].IsDir() {
			return entries[i].IsDir()
		}
		return entries[i].Name() < entries[j].Name()
	})
	base := strings.TrimSuffix(req.URL.Path, "/")
	var b strings.Builder
	b.WriteString("<!doctype html><meta charset=\"utf-8\"><title>ShareDock</title>")
	b.WriteString("<style>body{font:14px/1.6 -apple-system,'Segoe UI',sans-serif;margin:32px;color:#222}")
	b.WriteString("a{color:#2563eb;text-decoration:none}a:hover{text-decoration:underline}")
	b.WriteString("li{list-style:none;padding:3px 0}ul{padding:0}</style>")
	b.WriteString("<h2>ShareDock 共享目录</h2><p>" + html.EscapeString(req.URL.Path) + "</p><ul>")
	if base != "/" && base != "" {
		b.WriteString("<li><a href=\"" + html.EscapeString(path.Dir(base)+"/") + "\">../</a></li>")
	}
	for _, e := range entries {
		name := e.Name()
		href := html.EscapeString(base + "/" + url.PathEscape(name))
		if e.IsDir() {
			name += "/"
			href += "/"
		}
		b.WriteString("<li><a href=\"" + href + "\">" + html.EscapeString(name) + "</a></li>")
	}
	b.WriteString("</ul>")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if req.Method == http.MethodHead {
		return true
	}
	_, _ = io.WriteString(w, b.String())
	return true
}

// safeJoin 把 URL 路径钉死在共享根内，挡住 .. 与盘符逃逸。
func safeJoin(root, urlPath string) (string, error) {
	clean := path.Clean("/" + strings.ReplaceAll(urlPath, "\\", "/"))
	full := filepath.Join(root, filepath.FromSlash(clean))
	rel, err := filepath.Rel(root, full)
	if err != nil {
		return "", err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", os.ErrPermission
	}
	return full, nil
}

// ---------------- FTP ----------------

type ftpAuth struct{ user, pass string }

func (a *ftpAuth) CheckPasswd(user, pass string) (bool, error) {
	return user == a.user && pass == a.pass, nil
}

type ftpFactory struct {
	root     string
	readOnly bool
}

func (f *ftpFactory) NewDriver() (server.Driver, error) {
	return &ftpDriver{root: f.root, readOnly: f.readOnly}, nil
}

type ftpDriver struct {
	root     string
	readOnly bool
}

func (d *ftpDriver) Init(*server.Conn) {}

func (d *ftpDriver) abs(p string) (string, error) {
	return safeJoin(d.root, p)
}

var errReadOnly = errors.New("只读模式：禁止修改")

func (d *ftpDriver) Stat(p string) (server.FileInfo, error) {
	full, err := d.abs(p)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(full)
	if err != nil {
		return nil, err
	}
	return ftpFileInfo{FileInfo: info}, nil
}

func (d *ftpDriver) ChangeDir(p string) error {
	full, err := d.abs(p)
	if err != nil {
		return err
	}
	info, err := os.Stat(full)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("不是目录")
	}
	return nil
}

func (d *ftpDriver) ListDir(p string, cb func(server.FileInfo) error) error {
	full, err := d.abs(p)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(full)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if err := cb(ftpFileInfo{FileInfo: info}); err != nil {
			return err
		}
	}
	return nil
}

func (d *ftpDriver) DeleteDir(p string) error {
	if d.readOnly {
		return errReadOnly
	}
	full, err := d.abs(p)
	if err != nil {
		return err
	}
	if filepath.Clean(full) == filepath.Clean(d.root) {
		return os.ErrPermission
	}
	return os.Remove(full)
}

func (d *ftpDriver) DeleteFile(p string) error {
	if d.readOnly {
		return errReadOnly
	}
	full, err := d.abs(p)
	if err != nil {
		return err
	}
	return os.Remove(full)
}

func (d *ftpDriver) Rename(from, to string) error {
	if d.readOnly {
		return errReadOnly
	}
	src, err := d.abs(from)
	if err != nil {
		return err
	}
	dst, err := d.abs(to)
	if err != nil {
		return err
	}
	return os.Rename(src, dst)
}

func (d *ftpDriver) MakeDir(p string) error {
	if d.readOnly {
		return errReadOnly
	}
	full, err := d.abs(p)
	if err != nil {
		return err
	}
	return os.MkdirAll(full, 0o755)
}

func (d *ftpDriver) GetFile(p string, offset int64) (int64, io.ReadCloser, error) {
	full, err := d.abs(p)
	if err != nil {
		return 0, nil, err
	}
	file, err := os.Open(full)
	if err != nil {
		return 0, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return 0, nil, err
	}
	if offset > 0 {
		if _, err := file.Seek(offset, io.SeekStart); err != nil {
			file.Close()
			return 0, nil, err
		}
	}
	return info.Size(), file, nil
}

func (d *ftpDriver) PutFile(p string, r io.Reader, appendData bool) (int64, error) {
	if d.readOnly {
		return 0, errReadOnly
	}
	full, err := d.abs(p)
	if err != nil {
		return 0, err
	}
	flags := os.O_CREATE | os.O_WRONLY
	if appendData {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	file, err := os.OpenFile(full, flags, 0o644)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	return io.Copy(file, r)
}

type ftpFileInfo struct{ os.FileInfo }

func (f ftpFileInfo) Owner() string { return "owner" }
func (f ftpFileInfo) Group() string { return "group" }