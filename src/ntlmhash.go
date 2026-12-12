package main

// 口令哈希与磁盘容量：SMB 的 NTLMv2 校验需要 NT 哈希（UTF-16LE 的 MD4），
// 标准库没有 MD4，这里给一份最小实现。

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func ntHash(pass string) []byte {
	return md4Sum(utf16le(pass))
}

// md4Sum 计算 MD4 摘要（RFC 1320）。
func md4Sum(msg []byte) []byte {
	origLen := uint64(len(msg)) * 8
	msg = append(append([]byte{}, msg...), 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0)
	}
	var lenBytes [8]byte
	for i := 0; i < 8; i++ {
		lenBytes[i] = byte(origLen >> (8 * uint(i)))
	}
	msg = append(msg, lenBytes[:]...)

	var a, b, c, d uint32 = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
	rot := func(x uint32, n uint) uint32 { return x<<n | x>>(32-n) }
	f := func(x, y, z uint32) uint32 { return (x & y) | (^x & z) }
	g := func(x, y, z uint32) uint32 { return (x & y) | (x & z) | (y & z) }
	h := func(x, y, z uint32) uint32 { return x ^ y ^ z }

	for off := 0; off < len(msg); off += 64 {
		var x [16]uint32
		for i := 0; i < 16; i++ {
			x[i] = uint32(msg[off+i*4]) | uint32(msg[off+i*4+1])<<8 |
				uint32(msg[off+i*4+2])<<16 | uint32(msg[off+i*4+3])<<24
		}
		aa, bb, cc, dd := a, b, c, d
		s1 := []uint{3, 7, 11, 19}
		for i := 0; i < 16; i++ {
			k := i
			s := s1[i%4]
			switch i % 4 {
			case 0:
				a = rot(a+f(b, c, d)+x[k], s)
			case 1:
				d = rot(d+f(a, b, c)+x[k], s)
			case 2:
				c = rot(c+f(d, a, b)+x[k], s)
			case 3:
				b = rot(b+f(c, d, a)+x[k], s)
			}
		}
		s2 := []uint{3, 5, 9, 13}
		order2 := []int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
		for i := 0; i < 16; i++ {
			k := order2[i]
			s := s2[i%4]
			switch i % 4 {
			case 0:
				a = rot(a+g(b, c, d)+x[k]+0x5a827999, s)
			case 1:
				d = rot(d+g(a, b, c)+x[k]+0x5a827999, s)
			case 2:
				c = rot(c+g(d, a, b)+x[k]+0x5a827999, s)
			case 3:
				b = rot(b+g(c, d, a)+x[k]+0x5a827999, s)
			}
		}
		s3 := []uint{3, 9, 11, 15}
		order3 := []int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
		for i := 0; i < 16; i++ {
			k := order3[i]
			s := s3[i%4]
			switch i % 4 {
			case 0:
				a = rot(a+h(b, c, d)+x[k]+0x6ed9eba1, s)
			case 1:
				d = rot(d+h(a, b, c)+x[k]+0x6ed9eba1, s)
			case 2:
				c = rot(c+h(d, a, b)+x[k]+0x6ed9eba1, s)
			case 3:
				b = rot(b+h(c, d, a)+x[k]+0x6ed9eba1, s)
			}
		}
		a += aa
		b += bb
		c += cc
		d += dd
	}
	out := make([]byte, 16)
	vals := []uint32{a, b, c, d}
	for i, v := range vals {
		out[i*4] = byte(v)
		out[i*4+1] = byte(v >> 8)
		out[i*4+2] = byte(v >> 16)
		out[i*4+3] = byte(v >> 24)
	}
	return out
}

type diskFreeSpaceEx struct {
	FreeBytesAvailable     uint64
	TotalNumberOfBytes     uint64
	TotalNumberOfFreeBytes uint64
}

var procGetDiskFreeSpaceEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetDiskFreeSpaceExW")

// diskFree 返回某个目录所在卷的总容量与可用容量（字节）。
func diskFree(dir string) (uint64, uint64, bool) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, 0, false
	}
	var info diskFreeSpaceEx
	r, _, _ := procGetDiskFreeSpaceEx.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&info)), 0, 0)
	if r == 0 {
		return 0, 0, false
	}
	return info.TotalNumberOfBytes, info.FreeBytesAvailable, true
}