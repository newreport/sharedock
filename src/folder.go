package main

import (
	"unsafe"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

// walk 没有封装「选择文件夹」对话框（COM 的 IFileDialog 要写一大坨），
// 这里直接用 shell32 的 SHBrowseForFolderW，几十行就够，也不引入新依赖。

var (
	shell32                  = windows.NewLazySystemDLL("shell32.dll")
	ole32                    = windows.NewLazySystemDLL("ole32.dll")
	procSHBrowseForFolderW   = shell32.NewProc("SHBrowseForFolderW")
	procSHGetPathFromIDListW = shell32.NewProc("SHGetPathFromIDListW")
	procCoTaskMemFree        = ole32.NewProc("CoTaskMemFree")
	procCoInitializeEx       = ole32.NewProc("CoInitializeEx")
)

type browseInfo struct {
	hwndOwner      windows.Handle
	pidlRoot       uintptr
	pszDisplayName *uint16
	lpszTitle      *uint16
	ulFlags        uint32
	lpfn           uintptr
	lParam         uintptr
	iImage         int32
}

const (
	bifReturnOnlyFSDirs = 0x0001
	bifEditBox          = 0x0010
	bifNewDialogStyle   = 0x0040
	coinitApartment     = 0x2
)

// pickFolder 弹出系统的选择文件夹对话框；取消返回空串。
func pickFolder(owner win.HWND, title string) string {
	// 主线程可能已经在别的线程模型里初始化过 COM，这里失败也无所谓
	_, _, _ = procCoInitializeEx.Call(0, coinitApartment)

	display := make([]uint16, windows.MAX_PATH)
	titlePtr, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return ""
	}
	bi := browseInfo{
		hwndOwner:      windows.Handle(owner),
		pszDisplayName: &display[0],
		lpszTitle:      titlePtr,
		ulFlags:        bifReturnOnlyFSDirs | bifEditBox | bifNewDialogStyle,
	}
	pidl, _, _ := procSHBrowseForFolderW.Call(uintptr(unsafe.Pointer(&bi)))
	if pidl == 0 {
		return ""
	}
	defer procCoTaskMemFree.Call(pidl)

	out := make([]uint16, windows.MAX_PATH)
	ok, _, _ := procSHGetPathFromIDListW.Call(pidl, uintptr(unsafe.Pointer(&out[0])))
	if ok == 0 {
		return ""
	}
	return windows.UTF16ToString(out)
}