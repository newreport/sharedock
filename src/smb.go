package main

// Windows 相关小工具：管理员检测、隐藏窗口执行、防火墙放行、本机 IP 枚举。

import (
	"fmt"
	"os"
	"os/exec"
	"net"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// runHidden 跑一个外部命令，不弹黑框。
func runHidden(name string, env []string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// firewallAllow 为入站 TCP 端口（可写 "2121" 或 "50000-50100"）放行防火墙。
// 规则名用固定前缀，重启时先删同名规则再加，避免堆积。
func firewallAllow(ruleName, portSpec string) error {
	_, _ = runHidden("netsh", nil, "advfirewall", "firewall", "delete", "rule", "name="+ruleName)
	out, err := runHidden("netsh", nil, "advfirewall", "firewall", "add", "rule",
		"name="+ruleName, "dir=in", "action=allow", "protocol=TCP", "localport="+portSpec)
	if err != nil {
		return fmt.Errorf("%v %s", err, out)
	}
	return nil
}

// localIPv4s 列出本机可用于访问的 IPv4，内网地址排在前面。
func localIPv4s() []string {
	var private, public []string
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return []string{"127.0.0.1"}
	}
	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() {
			continue
		}
		ip4 := ipnet.IP.To4()
		if ip4 == nil {
			continue
		}
		s := ip4.String()
		if strings.HasPrefix(s, "169.254.") {
			continue
		}
		if ipnet.IP.IsPrivate() {
			private = append(private, s)
		} else {
			public = append(public, s)
		}
	}
	sort.Strings(private)
	sort.Strings(public)
	out := append(private, public...)
	if len(out) == 0 {
		out = []string{"127.0.0.1"}
	}
	return out
}

func primaryIPv4() string {
	return localIPv4s()[0]
}

// applyFirewallRules 逐条放行端口；失败只记日志，不打断服务。
func applyFirewallRules(cfg *Config, logf func(string)) {
	if !isElevated() {
		logf("跳过防火墙放行：需要管理员权限（本机访问不受影响）")
		return
	}
	done := 0
	if cfg.EnableFTP {
		if err := firewallAllow(fmt.Sprintf("ShareDock-FTP-%d", cfg.FTPPort), strconv.Itoa(cfg.FTPPort)); err != nil {
			logf("放行 FTP 端口失败：" + err.Error())
		} else {
			done++
		}
		if cfg.PasvFrom > 0 && cfg.PasvTo >= cfg.PasvFrom {
			spec := fmt.Sprintf("%d-%d", cfg.PasvFrom, cfg.PasvTo)
			if err := firewallAllow("ShareDock-FTP-PASV", spec); err != nil {
				logf("放行 FTP 被动端口失败：" + err.Error())
			} else {
				done++
			}
		}
	}
	if cfg.EnableDAV {
		if err := firewallAllow(fmt.Sprintf("ShareDock-DAV-%d", cfg.DAVPort), strconv.Itoa(cfg.DAVPort)); err != nil {
			logf("放行 WebDAV 端口失败：" + err.Error())
		} else {
			done++
		}
	}
	if cfg.EnableSMB {
		if err := firewallAllow(fmt.Sprintf("ShareDock-SMB-%d", cfg.SMBPort), strconv.Itoa(cfg.SMBPort)); err != nil {
			logf("放行 SMB 端口失败：" + err.Error())
		} else {
			done++
		}
	}
	if done > 0 {
		logf(fmt.Sprintf("防火墙已放行 %d 条规则（前缀 ShareDock-）", done))
	}
}
