package main

// 诊断输出：设置环境变量 SHAREDOCK_DEBUG_SMB=1 时，把 SMB 报文级错误打到 stderr。
// 平时保持静默，不影响性能。

import (
	"fmt"
	"os"
	"sync"
)

var smbDebugOnce sync.Once
var smbDebugOn bool

func smbDebug() bool {
	smbDebugOnce.Do(func() { smbDebugOn = os.Getenv("SHAREDOCK_DEBUG_SMB") == "1" })
	return smbDebugOn
}

func smbLogf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[smb] "+format+"\n", args...)
}