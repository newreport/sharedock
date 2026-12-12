package main

// 启动失败时把错误写到 exe 同目录的 startup-error.txt。
// GUI 版没有控制台，出问题只能靠这个文件排查（正常启动不会生成）。

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func writeStartupError(err error) {
	path := filepath.Join(exeDir(), "startup-error.txt")
	line := fmt.Sprintf("%s\r\n%v\r\n", time.Now().Format("2006-01-02 15:04:05"), err)
	f, ferr := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if ferr != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line)
}