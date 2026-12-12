package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// runHeadless 是「不开界面，按配置直接跑」的模式：
// 用来自动化测试、或者丢到计划任务里当常驻共享服务。
// runFor > 0 时到点自动停止，便于脚本化验收。
func runHeadless(cfg *Config, runFor time.Duration) {
	// 控制台默认是 GBK，日志里有中文，切到 UTF-8 免得满屏乱码
	_ = windows.SetConsoleOutputCP(65001)
	runner := NewRunner()
	logf := func(s string) { fmt.Println(time.Now().Format("15:04:05"), s) }

	logf("共享目录：" + cfg.Root)
	notes, err := runner.Start(cfg)
	for _, line := range notes {
		logf(line)
	}
	if err != nil {
		logf("启动失败：" + err.Error())
		runner.Stop()
		os.Exit(1)
	}
	if cfg.Firewall {
		applyFirewallRules(cfg, logf)
	}
	for _, line := range runner.Addresses(cfg) {
		logf("  " + line)
	}
	logf("服务运行中，Ctrl+C 停止")

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	if runFor > 0 {
		logf(fmt.Sprintf("%s 后自动停止", runFor))
		select {
		case <-time.After(runFor):
		case <-ch:
		}
	} else {
		<-ch
	}

	for _, line := range runner.Stop() {
		logf(line)
	}
}