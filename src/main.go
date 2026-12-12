package main

import (
	"flag"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

type App struct {
	mw *walk.MainWindow

	dirEdit     *walk.LineEdit
	ipEdit      *walk.LineEdit
	userEdit    *walk.LineEdit
	passEdit    *walk.LineEdit
	ftpPortEdit *walk.LineEdit
	davPortEdit *walk.LineEdit
	smbPortEdit *walk.LineEdit
	smbNameEdit *walk.LineEdit

	chkFTP *walk.CheckBox
	chkDAV *walk.CheckBox
	chkSMB *walk.CheckBox
	chkRO  *walk.CheckBox
	chkFW  *walk.CheckBox

	btnStart *walk.PushButton
	btnStop  *walk.PushButton
	status   *walk.Label
	logView  *walk.TextEdit

	cfg    *Config
	runner *Runner
}

func main() {
	cfgPath := flag.String("config", "", "配置文件路径（默认 exe 同目录 config.json）")
	noGUI := flag.Bool("nogui", false, "无界面模式：按配置文件启动服务并保持前台")
	runFor := flag.Int("runfor", 0, "无界面模式下运行多少秒后自动停止（0 = 一直跑到 Ctrl+C）")
	flag.Parse()

	if *cfgPath != "" {
		configFileOverride = *cfgPath
	}
	cfg := loadConfig()

	if *noGUI {
		runHeadless(cfg, time.Duration(*runFor)*time.Second)
		return
	}

	app := &App{cfg: cfg, runner: NewRunner()}
	if err := app.build(); err != nil {
		writeStartupError(err)
		walk.MsgBox(nil, "启动失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	app.mw.Run()
	// 关窗即停服，避免共享残留在系统里
	for _, line := range app.runner.Stop() {
		app.logf("%s", line)
	}
	_ = app.cfg.save()
}

// fixed 生成"最小宽度=最大宽度"的尺寸，用来把控件钉死在固定宽度上。
// walk 的 BoxLayout 只在 max > min 时分配多余空间，因此 MinSize 与 MaxSize
// 取同一个值即可阻止输入框被拉伸。
func fixed(w int) (Size, Size) {
	return Size{Width: w}, Size{Width: w}
}

func (a *App) build() error {
	cfg := a.cfg
	labW, labH := fixed(82)
	dirW, dirH := fixed(500)
	ipW, ipH := fixed(150)
	smallW, smallH := fixed(150)
	portW, portH := fixed(72)

	err := MainWindow{
		AssignTo: &a.mw,
		Title:    "ShareDock · 本机三协议共享坞（SMB / WebDAV / FTP）",
		Size:     Size{Width: 900, Height: 760},
		MinSize:  Size{Width: 860, Height: 660},
		Layout:   VBox{Spacing: 8},
		Children: []Widget{
			GroupBox{
				Title:  "共享设置",
				Layout: VBox{Spacing: 7},
				Children: []Widget{
					Composite{
						Layout: HBox{Spacing: 6},
						Children: []Widget{
							Label{Text: "共享目录", MinSize: labW, MaxSize: labH},
							LineEdit{AssignTo: &a.dirEdit, Text: cfg.Root, ReadOnly: true, MinSize: dirW, MaxSize: dirH},
							PushButton{Text: "浏览…", MinSize: Size{Width: 72}, MaxSize: Size{Width: 72}, OnClicked: a.onBrowse},
							PushButton{Text: "打开", MinSize: Size{Width: 58}, MaxSize: Size{Width: 58}, OnClicked: a.onOpenDir},
							HSpacer{},
						},
					},
					Composite{
						Layout: HBox{Spacing: 6},
						Children: []Widget{
							Label{Text: "监听地址", MinSize: labW, MaxSize: labH},
							LineEdit{AssignTo: &a.ipEdit, Text: cfg.ListenIP, MinSize: ipW, MaxSize: ipH},
							Label{Text: "0.0.0.0 = 所有网卡；也可填本机某个 IP"},
							HSpacer{},
						},
					},
					Composite{
						Layout: HBox{Spacing: 6},
						Children: []Widget{
							Label{Text: "用户名", MinSize: labW, MaxSize: labH},
							LineEdit{AssignTo: &a.userEdit, Text: cfg.User, MinSize: smallW, MaxSize: smallH},
							Label{Text: "密码"},
							LineEdit{AssignTo: &a.passEdit, Text: cfg.Pass, PasswordMode: true, MinSize: smallW, MaxSize: smallH},
							Label{Text: "三种协议共用这一对账号"},
							HSpacer{},
						},
					},
					Composite{
						Layout: HBox{Spacing: 6},
						Children: []Widget{
							Label{Text: "FTP 端口", MinSize: labW, MaxSize: labH},
							LineEdit{AssignTo: &a.ftpPortEdit, Text: strconv.Itoa(cfg.FTPPort), MinSize: portW, MaxSize: portH},
							Label{Text: "WebDAV 端口"},
							LineEdit{AssignTo: &a.davPortEdit, Text: strconv.Itoa(cfg.DAVPort), MinSize: portW, MaxSize: portH},
							Label{Text: "SMB 端口"},
							LineEdit{AssignTo: &a.smbPortEdit, Text: strconv.Itoa(cfg.SMBPort), MinSize: portW, MaxSize: portH},
							HSpacer{},
						},
					},
					Composite{
						Layout: HBox{Spacing: 6},
						Children: []Widget{
							Label{Text: "SMB 共享名", MinSize: labW, MaxSize: labH},
							LineEdit{AssignTo: &a.smbNameEdit, Text: cfg.SMBName, MinSize: smallW, MaxSize: smallH},
							Label{Text: `UNC 路径末尾那段，如 \\IP:1445\ShareDock`},
							HSpacer{},
						},
					},
					Composite{
						Layout: HBox{Spacing: 16},
						Children: []Widget{
							CheckBox{AssignTo: &a.chkFTP, Text: "启用 FTP", Checked: cfg.EnableFTP},
							CheckBox{AssignTo: &a.chkDAV, Text: "启用 WebDAV", Checked: cfg.EnableDAV},
							CheckBox{AssignTo: &a.chkSMB, Text: "启用 SMB", Checked: cfg.EnableSMB},
							CheckBox{AssignTo: &a.chkRO, Text: "只读（禁止上传 / 删除）", Checked: cfg.ReadOnly},
							HSpacer{},
						},
					},
					Composite{
						Layout: HBox{Spacing: 6},
						Children: []Widget{
							CheckBox{AssignTo: &a.chkFW, Text: "自动放行 Windows 防火墙端口（无需管理员，仅首次需要权限确认）", Checked: cfg.Firewall},
							HSpacer{},
						},
					},
				},
			},
			Composite{
				Layout: HBox{Spacing: 8},
				Children: []Widget{
					PushButton{AssignTo: &a.btnStart, Text: "启动服务", MinSize: Size{Width: 96}, MaxSize: Size{Width: 96}, OnClicked: a.onStart},
					PushButton{AssignTo: &a.btnStop, Text: "停止服务", MinSize: Size{Width: 96}, MaxSize: Size{Width: 96}, Enabled: false, OnClicked: a.onStop},
					PushButton{Text: "复制访问地址", MinSize: Size{Width: 112}, MaxSize: Size{Width: 112}, OnClicked: a.onCopyAddrs},
					PushButton{Text: "查看本机 IP", MinSize: Size{Width: 100}, MaxSize: Size{Width: 100}, OnClicked: a.onShowIPs},
					HSpacer{},
				},
			},
			GroupBox{
				Title:  "运行状态",
				Layout: VBox{Spacing: 4},
				Children: []Widget{
					Label{AssignTo: &a.status, Text: "已停止"},
					TextEdit{AssignTo: &a.logView, ReadOnly: true, VScroll: true, Text: "",
						MinSize: Size{Height: 210}, MaxSize: Size{Height: 4000}},
				},
			},
		},
	}.Create()
	if err != nil {
		return err
	}

	a.logf("就绪。选好共享目录后点「启动服务」。")
	a.logf("三种协议都在本程序内部实现，不依赖 Windows 原生共享，普通权限即可运行。")
	return nil
}

func (a *App) logf(format string, v ...interface{}) {
	msg := fmt.Sprintf(format, v...)
	if a.logView == nil {
		return
	}
	a.logView.AppendText(time.Now().Format("15:04:05") + "  " + msg + "\r\n")
}

func (a *App) setStatus(text string) {
	if a.status != nil {
		a.status.SetText(text)
	}
}

func (a *App) onBrowse() {
	path := pickFolder(a.mw.Handle(), "选择要共享的目录")
	if path != "" {
		a.dirEdit.SetText(path)
	}
}

func (a *App) onOpenDir() {
	dir := strings.TrimSpace(a.dirEdit.Text())
	if dir == "" {
		return
	}
	_ = exec.Command("explorer", dir).Start()
}

func (a *App) onShowIPs() {
	a.logf("本机 IPv4：%s", strings.Join(localIPv4s(), "  "))
}

func (a *App) readForm() (*Config, error) {
	cfg := &Config{
		Root:      strings.TrimSpace(a.dirEdit.Text()),
		ListenIP:  strings.TrimSpace(a.ipEdit.Text()),
		User:      strings.TrimSpace(a.userEdit.Text()),
		Pass:      a.passEdit.Text(),
		SMBName:   strings.TrimSpace(a.smbNameEdit.Text()),
		EnableFTP: a.chkFTP.Checked(),
		EnableDAV: a.chkDAV.Checked(),
		EnableSMB: a.chkSMB.Checked(),
		ReadOnly:  a.chkRO.Checked(),
		Firewall:  a.chkFW.Checked(),
	}
	if cfg.Root == "" {
		return nil, fmt.Errorf("请先选择共享目录")
	}
	if cfg.ListenIP == "" {
		cfg.ListenIP = "0.0.0.0"
	}
	if cfg.EnableFTP || cfg.EnableDAV || cfg.EnableSMB {
		if cfg.User == "" || cfg.Pass == "" {
			return nil, fmt.Errorf("启用共享时必须填写用户名和密码")
		}
	}
	parsePort := func(label, text string) (int, error) {
		n, err := strconv.Atoi(strings.TrimSpace(text))
		if err != nil || n < 1 || n > 65535 {
			return 0, fmt.Errorf("%s 必须是 1-65535 的整数", label)
		}
		return n, nil
	}
	var err error
	if cfg.FTPPort, err = parsePort("FTP 端口", a.ftpPortEdit.Text()); err != nil {
		return nil, err
	}
	if cfg.DAVPort, err = parsePort("WebDAV 端口", a.davPortEdit.Text()); err != nil {
		return nil, err
	}
	if cfg.SMBPort, err = parsePort("SMB 端口", a.smbPortEdit.Text()); err != nil {
		return nil, err
	}
	if cfg.FTPPort == cfg.DAVPort || cfg.FTPPort == cfg.SMBPort || cfg.DAVPort == cfg.SMBPort {
		return nil, fmt.Errorf("FTP / WebDAV / SMB 不能共用同一个端口")
	}
	if cfg.EnableSMB && cfg.SMBName == "" {
		return nil, fmt.Errorf("启用 SMB 时必须填写共享名")
	}
	cfg.PasvFrom = a.cfg.PasvFrom
	cfg.PasvTo = a.cfg.PasvTo
	cfg.normalize()
	return cfg, nil
}

func (a *App) onStart() {
	if a.runner.Running() {
		return
	}
	cfg, err := a.readForm()
	if err != nil {
		walk.MsgBox(a.mw, "设置不完整", err.Error(), walk.MsgBoxIconWarning)
		return
	}
	notes, err := a.runner.Start(cfg)
	for _, line := range notes {
		a.logf("%s", line)
	}
	if err != nil {
		a.logf("启动失败：%s", err.Error())
		walk.MsgBox(a.mw, "启动失败", err.Error(), walk.MsgBoxIconError)
		if !a.runner.Running() {
			return
		}
	}
	a.cfg = cfg
	_ = cfg.save()
	a.btnStart.SetEnabled(false)
	a.btnStop.SetEnabled(true)
	a.setStatus("运行中：" + strings.Join(a.runner.Addresses(cfg), "    "))
	a.logf("访问账号：%s / %s", cfg.User, cfg.Pass)
	if cfg.Firewall {
		applyFirewallRules(cfg, func(s string) { a.logf("%s", s) })
	}
	a.logf("挂载提示：WebDAV 地址填 %s ，FTP 填 %s:%d ，SMB 填 \\\\%s:%d\\%s",
		fmt.Sprintf("http://%s:%d/", primaryIPv4(), cfg.DAVPort), primaryIPv4(), cfg.FTPPort, primaryIPv4(), cfg.SMBPort, cfg.SMBName)
}

func (a *App) onStop() {
	for _, line := range a.runner.Stop() {
		a.logf("%s", line)
	}
	a.btnStart.SetEnabled(true)
	a.btnStop.SetEnabled(false)
	a.setStatus("已停止")
}

func (a *App) onCopyAddrs() {
	clip := walk.Clipboard()
	text := "共享目录：" + strings.TrimSpace(a.dirEdit.Text()) + "\r\n" +
		"账号：" + strings.TrimSpace(a.userEdit.Text()) + " / " + a.passEdit.Text() + "\r\n" +
		strings.Join(a.runner.Addresses(a.cfg), "\r\n")
	if err := clip.SetText(text); err != nil {
		a.logf("复制失败：%s", err.Error())
		return
	}
	a.logf("访问地址已复制到剪贴板")
}
