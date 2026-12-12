package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// Config 是持久化到 exe 同目录 config.json 的全部设置。
type Config struct {
	// 共享目录：三种协议都从这里取内容
	Root string `json:"root"`
	// 监听地址：0.0.0.0 表示所有网卡；也可填本机某个 IP 只在该网卡上开
	ListenIP string `json:"listenIp"`
	// 三种协议的登录账号（FTP / WebDAV / SMB 共用这一对用户名密码）
	User string `json:"user"`
	Pass string `json:"pass"`

	FTPPort int `json:"ftpPort"`
	DAVPort int `json:"davPort"`
	// SMB 共享名与对外端口（本程序自带 SMB2 服务，建议用 1445，避开系统占用的 445）
	SMBName string `json:"smbName"`
	SMBPort int    `json:"smbPort"`

	EnableFTP bool `json:"enableFtp"`
	EnableDAV bool `json:"enableDav"`
	EnableSMB bool `json:"enableSmb"`

	// 只读：FTP / WebDAV / SMB 一律拒绝写、删除、改名
	ReadOnly bool `json:"readOnly"`
	// Firewall：为端口添加 Windows 防火墙入站放行规则
	Firewall bool `json:"firewall"`

	// FTP 被动模式端口范围
	PasvFrom int `json:"pasvFrom"`
	PasvTo   int `json:"pasvTo"`
}

// configFileOverride 由 -config 命令行参数写入，便于无界面模式用指定配置跑测试。
var configFileOverride string

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		cwd, _ := os.Getwd()
		return cwd
	}
	return filepath.Dir(exe)
}

func configPath() string {
	if configFileOverride != "" {
		return configFileOverride
	}
	return filepath.Join(exeDir(), "config.json")
}

func defaultConfig() *Config {
	home, _ := os.UserHomeDir()
	return &Config{
		Root:       filepath.Join(home, "Desktop"),
		ListenIP:   "0.0.0.0",
		User:       "share",
		Pass:       "share1234",
		FTPPort:    2121,
		DAVPort:    8090,
		SMBName:    "ShareDock",
		SMBPort:    1445,
		EnableFTP:  true,
		EnableDAV:  true,
		EnableSMB:  true,
		ReadOnly:   true,
		Firewall:   true,
		PasvFrom:   50000,
		PasvTo:     50100,
	}
}

// normalize 把读到的旧配置/缺省字段补齐成可运行的值。
func (c *Config) normalize() {
	d := defaultConfig()
	if strings.TrimSpace(c.Root) == "" {
		c.Root = d.Root
	}
	if strings.TrimSpace(c.ListenIP) == "" {
		c.ListenIP = d.ListenIP
	}
	if strings.TrimSpace(c.User) == "" {
		c.User = d.User
	}
	if c.FTPPort <= 0 || c.FTPPort > 65535 {
		c.FTPPort = d.FTPPort
	}
	if c.DAVPort <= 0 || c.DAVPort > 65535 {
		c.DAVPort = d.DAVPort
	}
	if c.SMBPort <= 0 || c.SMBPort > 65535 {
		c.SMBPort = d.SMBPort
	}
	if strings.TrimSpace(c.SMBName) == "" {
		c.SMBName = d.SMBName
	}
	if c.PasvFrom <= 0 || c.PasvFrom > 65535 {
		c.PasvFrom = d.PasvFrom
	}
	if c.PasvTo <= 0 || c.PasvTo > 65535 || c.PasvTo < c.PasvFrom {
		c.PasvTo = d.PasvTo
	}
}

// loadConfig 读不到或解析失败时返回默认值，保证界面上永远有可用内容。
func loadConfig() *Config {
	raw, err := os.ReadFile(configPath())
	if err != nil {
		return defaultConfig()
	}
	cfg := defaultConfig()
	if err := json.Unmarshal(raw, cfg); err != nil {
		return defaultConfig()
	}
	cfg.normalize()
	return cfg
}

func (c *Config) save() error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(configPath(), raw, 0o644)
}
