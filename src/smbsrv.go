package main

// 内置 SMB2 服务端（子集实现）
//
// 为什么不用 Windows 原生共享：系统共享依赖管理员权限、固定 445 端口、还要建本机账号，
// 而且部分 Windows 版本会对第三方纯 JS 客户端的 NTLM 报文挑刺导致树连接被拒。
// 这里实现远程挂载客户端所需的最小 SMB2（方言 2.0.2 / 2.1）能力集合：
// NEGOTIATE / SESSION_SETUP(NTLMv2) / TREE_CONNECT / CREATE / READ / WRITE / CLOSE /
// QUERY_DIRECTORY / QUERY_INFO / SET_INFO / FLUSH / ECHO / TREE_DISCONNECT / LOGOFF。
// 无签名、无加密，全部按配置的共享目录做路径约束。

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

const (
	smbCmdNegotiate      = 0
	smbCmdSessionSetup   = 1
	smbCmdLogoff         = 2
	smbCmdTreeConnect    = 3
	smbCmdTreeDisconnect = 4
	smbCmdCreate         = 5
	smbCmdClose          = 6
	smbCmdFlush          = 7
	smbCmdRead           = 8
	smbCmdWrite          = 9
	smbCmdEcho           = 13
	smbCmdQueryDir       = 14
	smbCmdQueryInfo      = 16
	smbCmdSetInfo        = 17

	stSuccess             = 0x00000000
	stMoreProcessing      = 0xC0000016
	stNoMoreFiles         = 0x80000006
	stInvalidParameter    = 0xC000000D
	stAccessDenied        = 0xC0000022
	stNotFound            = 0xC0000034
	stObjectNameCollision = 0xC0000035
	stObjectPathNotFound  = 0xC000003A
	stLogonFailure        = 0xC000006D
	stBadNetworkName      = 0xC00000CC
	stNotSupported        = 0xC00000BB
	stFileClosed          = 0xC0000128
	stUserSessionDeleted  = 0xC0000203
	stDiskFull            = 0xC000007F
	stInvalidDeviceReq    = 0xC0000010
	stDirectoryNotEmpty   = 0xC0000101
	stCannotDelete        = 0xC0000121
)

// SMB2Server 是一台极简 SMB2 文件服务。
type SMB2Server struct {
	root      string
	user      string
	ntHash    []byte // 口令的 NT 哈希（UTF-16LE 的 MD4）
	readOnly  bool
	shareName string
	hostName  string
	ln        net.Listener
	mu        sync.Mutex
	sessions  map[uint64]*smbSession
	closed    bool
}

type smbSession struct {
	id       uint64
	user     string
	authed   bool
	challenge []byte
	trees    map[uint32]*smbTree
	handles  map[uint64]*smbHandle
	nextFile uint64
}

type smbTree struct {
	id   uint32
	path string
}

type smbHandle struct {
	f        *os.File
	path     string
	isDir    bool
	dirAll   []os.DirEntry
	dirPos   int
	deleteOn bool
	mu       sync.Mutex
}

func newSMB2Server(root, user, pass, shareName string, readOnly bool, hostName string) *SMB2Server {
	return &SMB2Server{
		root:      root,
		user:      user,
		ntHash:    ntHash(pass),
		readOnly:  readOnly,
		shareName: strings.TrimSpace(shareName),
		hostName:  strings.ToUpper(hostName),
		sessions:  map[uint64]*smbSession{},
	}
}

// hostName 返回本机计算机名（SMB 认证里的主机标识）。
func hostName() string {
	if n, err := os.Hostname(); err == nil && n != "" {
		return n
	}
	return "SHAREDOCK"
}

// Listen 在指定地址上开始接受连接。
func (s *SMB2Server) Listen(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.ln = ln
	go s.acceptLoop()
	return nil
}

// Addr 返回实际监听地址。
func (s *SMB2Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Close 停止服务并断开所有连接。
func (s *SMB2Server) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.ln
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *SMB2Server) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.serveConn(conn)
	}
}

func (s *SMB2Server) serveConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Time{})
	head := make([]byte, 4)
	for {
		if _, err := io.ReadFull(conn, head); err != nil {
			return
		}
		n := int(head[1])<<16 | int(head[2])<<8 | int(head[3])
		if n < 64 || n > 8<<20 {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(conn, msg); err != nil {
			return
		}
		if !(msg[0] == 0xfe && msg[1] == 'S' && msg[2] == 'M' && msg[3] == 'B') {
			return
		}
		resp := s.handle(msg)
		if resp == nil {
			return
		}
		out := make([]byte, 4+len(resp))
		out[0] = 0
		out[1] = byte(len(resp) >> 16)
		out[2] = byte(len(resp) >> 8)
		out[3] = byte(len(resp))
		copy(out[4:], resp)
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}

// newResponse 按请求构造一个同 id / 同 session / 同 tree 的响应头。
func newResponse(req []byte, status uint32, body int) []byte {
	out := make([]byte, 64+body)
	copy(out[0:4], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(out[4:], 64)
	binary.LittleEndian.PutUint16(out[6:], 1)
	binary.LittleEndian.PutUint32(out[8:], status)
	copy(out[12:14], req[12:14])
	binary.LittleEndian.PutUint16(out[14:], 32)
	binary.LittleEndian.PutUint16(out[16:], 1) // SMB2_FLAGS_SERVER_TO_REDIRECTOR
	copy(out[24:32], req[24:32])
	copy(out[36:40], req[36:40])
	copy(out[40:48], req[40:48])
	return out
}

func (s *SMB2Server) handle(req []byte) []byte {
	cmd := binary.LittleEndian.Uint16(req[12:14])
	sessID := binary.LittleEndian.Uint64(req[40:48])
	resp := s.dispatch(req, cmd, sessID)
	if smbDebug() && resp != nil && len(resp) >= 12 {
		if st := binary.LittleEndian.Uint32(resp[8:12]); st != 0 && st != stMoreProcessing && st != stNoMoreFiles {
			smbLogf("cmd=%d sid=0x%x status=0x%x", cmd, sessID, st)
		}
	}
	return resp
}

func (s *SMB2Server) dispatch(req []byte, cmd uint16, sessID uint64) []byte {

	switch cmd {
	case smbCmdNegotiate:
		return s.onNegotiate(req)
	case smbCmdSessionSetup:
		return s.onSessionSetup(req)
	case smbCmdLogoff:
		s.mu.Lock()
		delete(s.sessions, sessID)
		s.mu.Unlock()
		resp := newResponse(req, stSuccess, 4)
		binary.LittleEndian.PutUint16(resp[64:], 4)
		return resp
	case smbCmdEcho:
		resp := newResponse(req, stSuccess, 4)
		binary.LittleEndian.PutUint16(resp[64:], 4)
		return resp
	}

	s.mu.Lock()
	sess := s.sessions[sessID]
	s.mu.Unlock()
	if sess == nil || !sess.authed {
		return errorResponse(req, stUserSessionDeleted)
	}

	switch cmd {
	case smbCmdTreeConnect:
		return s.onTreeConnect(req, sess)
	case smbCmdTreeDisconnect:
		treeID := binary.LittleEndian.Uint32(req[36:40])
		sess.trees[treeID] = nil
		resp := newResponse(req, stSuccess, 4)
		binary.LittleEndian.PutUint16(resp[64:], 4)
		return resp
	case smbCmdCreate:
		return s.onCreate(req, sess)
	case smbCmdClose:
		return s.onClose(req, sess)
	case smbCmdRead:
		return s.onRead(req, sess)
	case smbCmdWrite:
		return s.onWrite(req, sess)
	case smbCmdQueryDir:
		return s.onQueryDirectory(req, sess)
	case smbCmdQueryInfo:
		return s.onQueryInfo(req, sess)
	case smbCmdSetInfo:
		return s.onSetInfo(req, sess)
	case smbCmdFlush:
		resp := newResponse(req, stSuccess, 4)
		binary.LittleEndian.PutUint16(resp[64:], 4)
		return resp
	}
	return errorResponse(req, stNotSupported)
}

func errorResponse(req []byte, status uint32) []byte {
	resp := newResponse(req, status, 8)
	binary.LittleEndian.PutUint16(resp[64:], 9)
	return resp
}

// ---------- NEGOTIATE ----------

func (s *SMB2Server) onNegotiate(req []byte) []byte {
	count := int(binary.LittleEndian.Uint16(req[66:68]))
	chosen := uint16(0)
	for i := 0; i < count; i++ {
		off := 64 + 36 + i*2
		if off+2 > len(req) {
			break
		}
		d := binary.LittleEndian.Uint16(req[off:])
		switch d {
		case 0x0210, 0x0202, 0x0300, 0x0302, 0x0311:
			if chosen == 0 || d < chosen {
				chosen = d
			}
		}
	}
	if chosen == 0 {
		chosen = 0x0202
	}
	resp := newResponse(req, stSuccess, 64)
	binary.LittleEndian.PutUint16(resp[64:], 65)
	binary.LittleEndian.PutUint16(resp[66:], 1) // SecurityMode: 开启签名能力
	binary.LittleEndian.PutUint16(resp[68:], chosen)
	binary.LittleEndian.PutUint16(resp[70:], 0)
	guid := make([]byte, 16)
	_, _ = rand.Read(guid)
	copy(resp[72:88], guid)
	binary.LittleEndian.PutUint32(resp[88:], 0)         // Capabilities
	binary.LittleEndian.PutUint32(resp[92:], 1<<20)     // MaxTransactSize
	binary.LittleEndian.PutUint32(resp[96:], 1<<20)     // MaxReadSize
	binary.LittleEndian.PutUint32(resp[100:], 1<<20)    // MaxWriteSize
	now := uint64(time.Now().UnixNano()/100) + 116444736000000000
	binary.LittleEndian.PutUint64(resp[104:], now)
	binary.LittleEndian.PutUint64(resp[112:], now)
	binary.LittleEndian.PutUint16(resp[120:], 128) // SecurityBufferOffset
	binary.LittleEndian.PutUint16(resp[122:], 0)   // SecurityBufferLength
	return resp
}

// ---------- SESSION_SETUP ----------

func (s *SMB2Server) onSessionSetup(req []byte) []byte {
	secOff := int(binary.LittleEndian.Uint16(req[76:78]))
	secLen := int(binary.LittleEndian.Uint16(req[78:80]))
	curSess := binary.LittleEndian.Uint64(req[40:48])
	if secOff < 64 || secLen <= 0 || secOff+secLen > len(req) {
		return s.sessionReply(req, stLogonFailure, curSess, nil)
	}
	blob := req[secOff : secOff+secLen]
	p := indexOf(blob, []byte("NTLMSSP\x00"))
	if p < 0 {
		return s.sessionReply(req, stLogonFailure, curSess, nil)
	}
	ntlm := blob[p:]
	if len(ntlm) < 12 {
		return s.sessionReply(req, stInvalidParameter, curSess, nil)
	}
	switch ntlm[8] {
	case 1: // Type1：分配会话号并回挑战
		sessID := binary.LittleEndian.Uint64(req[40:48])
		if sessID == 0 {
			sessID = newSessionID()
		}
		challenge := make([]byte, 8)
		_, _ = rand.Read(challenge)
		s.mu.Lock()
		sess := s.sessions[sessID]
		if sess == nil {
			sess = &smbSession{id: sessID, trees: map[uint32]*smbTree{}, handles: map[uint64]*smbHandle{}}
			s.sessions[sessID] = sess
		}
		sess.challenge = challenge
		s.mu.Unlock()
		return s.sessionReply(req, stMoreProcessing, sessID, buildType2(challenge, s.hostName))
	case 3: // Type3：校验 NTLMv2
		sessID := binary.LittleEndian.Uint64(req[40:48])
		s.mu.Lock()
		sess := s.sessions[sessID]
		s.mu.Unlock()
		if sess == nil || sess.challenge == nil {
			return s.sessionReply(req, stLogonFailure, sessID, nil)
		}
		user, ok := s.checkType3(ntlm, sess.challenge)
		if !ok {
			s.mu.Lock()
			delete(s.sessions, sessID)
			s.mu.Unlock()
			return s.sessionReply(req, stLogonFailure, sessID, nil)
		}
		sess.user = user
		sess.authed = true
		return s.sessionReply(req, stSuccess, sessID, nil)
	}
	return s.sessionReply(req, stLogonFailure, binary.LittleEndian.Uint64(req[40:48]), nil)
}

func (s *SMB2Server) sessionReply(req []byte, status uint32, sessID uint64, sec []byte) []byte {
	body := 8 + len(sec)
	resp := newResponse(req, status, body)
	binary.LittleEndian.PutUint64(resp[40:], sessID)
	binary.LittleEndian.PutUint16(resp[64:], 9)
	binary.LittleEndian.PutUint16(resp[66:], 0) // SessionFlags：不签名、不加密
	if len(sec) == 0 {
		binary.LittleEndian.PutUint16(resp[68:], 0)
		binary.LittleEndian.PutUint16(resp[70:], 0)
	} else {
		binary.LittleEndian.PutUint16(resp[68:], 72)
		binary.LittleEndian.PutUint16(resp[70:], uint16(len(sec)))
		copy(resp[72:], sec)
	}
	return resp
}

var sessionSeq uint64
var sessionMu sync.Mutex

func newSessionID() uint64 {
	sessionMu.Lock()
	defer sessionMu.Unlock()
	sessionSeq++
	return 0x1000_0000_0000_0000 | sessionSeq
}

func buildType2(challenge []byte, hostName string) []byte {
	target := utf16le(hostName)
	av := []byte{}
	put := func(id uint16, val []byte) {
		var h [4]byte
		binary.LittleEndian.PutUint16(h[0:], id)
		binary.LittleEndian.PutUint16(h[2:], uint16(len(val)))
		av = append(av, h[:]...)
		av = append(av, val...)
	}
	put(2, utf16le("SHARE"))    // MsvAvNbDomainName
	put(1, utf16le(hostName))   // MsvAvNbComputerName
	put(3, utf16le(hostName))   // MsvAvDnsComputerName
	ts := make([]byte, 8)
	binary.LittleEndian.PutUint64(ts, uint64(time.Now().UnixNano()/100)+116444736000000000)
	put(7, ts) // MsvAvTimestamp
	av = append(av, 0, 0, 0, 0)

	// 头 48 字节 + targetName + targetInfo
	total := 48 + len(target) + len(av)
	out := make([]byte, total)
	copy(out[0:], []byte("NTLMSSP\x00"))
	out[8] = 2
	binary.LittleEndian.PutUint16(out[12:], uint16(len(target)))
	binary.LittleEndian.PutUint16(out[14:], uint16(len(target)))
	binary.LittleEndian.PutUint32(out[16:], 56)
	binary.LittleEndian.PutUint32(out[20:], 0x0080_8201)
	copy(out[24:32], challenge)
	binary.LittleEndian.PutUint16(out[40:], uint16(len(av)))
	binary.LittleEndian.PutUint16(out[42:], uint16(len(av)))
	binary.LittleEndian.PutUint32(out[44:], 56+uint32(len(target)))
	copy(out[48:], target)
	copy(out[48+len(target):], av)
	return out
}

// checkType3 校验 NTLMv2 响应，返回认证通过的用户名。
func (s *SMB2Server) checkType3(ntlm, challenge []byte) (string, bool) {
	if len(ntlm) < 52 {
		return "", false
	}
	rd := func(off int) (int, int) {
		if off+8 > len(ntlm) {
			return 0, 0
		}
		l := int(binary.LittleEndian.Uint16(ntlm[off:]))
		o := int(binary.LittleEndian.Uint32(ntlm[off+4:]))
		return o, l
	}
	ntOff, ntLen := rd(20)
	domOff, domLen := rd(28)
	userOff, userLen := rd(36)
	if ntLen < 32 || ntOff+ntLen > len(ntlm) {
		return "", false
	}
	user := fromUTF16(ntlm[userOff : userOff+userLen])
	domain := ""
	if domLen > 0 && domOff+domLen <= len(ntlm) {
		domain = fromUTF16(ntlm[domOff : domOff+domLen])
	}
	if !strings.EqualFold(strings.TrimSpace(user), s.user) {
		return "", false
	}
	ntResp := ntlm[ntOff : ntOff+ntLen]
	proof := ntResp[0:16]
	blob := ntResp[16:]

	v2 := hmacMD5(s.ntHash, utf16le(strings.ToUpper(user)+domain))
	expected := hmacMD5(v2, append(append([]byte{}, challenge...), blob...))
	if !hmac.Equal(proof, expected) {
		return "", false
	}
	return user, true
}

// ---------- TREE_CONNECT ----------

func (s *SMB2Server) onTreeConnect(req []byte, sess *smbSession) []byte {
	off := int(binary.LittleEndian.Uint16(req[68:70]))
	length := int(binary.LittleEndian.Uint16(req[70:72]))
	if off < 64 || length <= 0 || off+length > len(req) {
		return errorResponse(req, stBadNetworkName)
	}
	path := fromUTF16(req[off : off+length])
	parts := strings.Split(strings.TrimPrefix(path, `\\`), `\`)
	if len(parts) < 2 {
		return errorResponse(req, stBadNetworkName)
	}
	share := parts[1]
	if s.shareName != "" && !strings.EqualFold(share, s.shareName) {
		return errorResponse(req, stBadNetworkName)
	}
	treeID := uint32(len(sess.trees) + 1)
	for i := 1; ; i++ {
		taken := false
		for _, t := range sess.trees {
			if t != nil && t.id == uint32(i) {
				taken = true
				break
			}
		}
		if !taken {
			treeID = uint32(i)
			break
		}
	}
	sess.trees[treeID] = &smbTree{id: treeID, path: s.root}

	resp := newResponse(req, stSuccess, 16)
	binary.LittleEndian.PutUint32(resp[36:], treeID)
	binary.LittleEndian.PutUint16(resp[64:], 16)
	resp[66] = 1 // ShareType: disk
	binary.LittleEndian.PutUint32(resp[68:], 0)
	binary.LittleEndian.PutUint32(resp[72:], 0)
	binary.LittleEndian.PutUint32(resp[76:], 0x001F01FF) // MaximalAccess
	return resp
}

// ---------- CREATE ----------

func (s *SMB2Server) onCreate(req []byte, sess *smbSession) []byte {
	if len(req) < 64+56 {
		return errorResponse(req, stInvalidParameter)
	}
	desired := binary.LittleEndian.Uint32(req[64+24:])
	attrs := binary.LittleEndian.Uint32(req[64+28:])
	disp := binary.LittleEndian.Uint32(req[64+36:])
	opts := binary.LittleEndian.Uint32(req[64+40:])
	nameOff := int(binary.LittleEndian.Uint16(req[64+44:]))
	nameLen := int(binary.LittleEndian.Uint16(req[64+46:]))
	name := ""
	if nameLen > 0 && nameOff+nameLen <= len(req) {
		name = fromUTF16(req[nameOff : nameOff+nameLen])
	}
	treeID := binary.LittleEndian.Uint32(req[36:40])
	tree := sess.trees[treeID]
	if tree == nil {
		return errorResponse(req, stBadNetworkName)
	}
	full, err := s.resolve(tree.path, name)
	if err != nil {
		return errorResponse(req, stObjectPathNotFound)
	}
	wantDir := opts&0x00000001 != 0
	wantWrite := desired&0x00000002 != 0 || desired&0x00000004 != 0 || desired&0x00010000 != 0
	if s.readOnly && wantWrite {
		return errorResponse(req, stAccessDenied)
	}

	action := uint32(1) // FILE_OPENED
	create := disp == 2 || disp == 3 || disp == 5 || disp == 6 // CREATE / OPEN_IF / OVERWRITE_IF / ...
	createIf := disp == 3 || disp == 6
	overwrite := disp == 4 || disp == 5 || disp == 6

	info, statErr := os.Stat(full)
	if statErr != nil {
		if !create && !createIf {
			if !wantDir && strings.Contains(name, `\`) {
				// 目录还不存在时，客户端偶尔会先按文件打不开，交给上层报错
				return errorResponse(req, stObjectPathNotFound)
			}
			return errorResponse(req, stObjectPathNotFound)
		}
		if wantDir {
			if err := os.MkdirAll(full, 0o755); err != nil {
				return errorResponse(req, stAccessDenied)
			}
			action = 2
		} else {
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				return errorResponse(req, stAccessDenied)
			}
			f, err := os.OpenFile(full, os.O_CREATE|os.O_RDWR, 0o644)
			if err != nil {
				return errorResponse(req, stAccessDenied)
			}
			_ = f.Close()
			action = 2
		}
		info, _ = os.Stat(full)
	} else {
		// 已存在：客户端给的目录/文件标志不一定准，按实际类型处理
		if overwrite && !info.IsDir() && !s.readOnly {
			if err := os.Truncate(full, 0); err != nil {
				return errorResponse(req, stAccessDenied)
			}
			action = 3
		}
	}

	isDir := info != nil && info.IsDir()
	flags := os.O_RDONLY
	if !s.readOnly && !isDir {
		flags = os.O_RDWR
	}
	f, err := os.OpenFile(full, flags, 0o644)
	if err != nil {
		if smbDebug() {
			smbLogf("CREATE 打开失败 name=%q full=%q err=%v", name, full, err)
		}
		return errorResponse(req, stAccessDenied)
	}
	h := &smbHandle{f: f, path: full, isDir: isDir}
	if h.isDir {
		entries, err := os.ReadDir(full)
		if err == nil {
			h.dirAll = entries
		}
	}
	sess.nextFile++
	fid := sess.nextFile
	sess.handles[fid] = h

	resp := newResponse(req, stSuccess, 88)
	binary.LittleEndian.PutUint16(resp[64:], 89)
	resp[66] = 1 // oplock none
	resp[67] = 0
	binary.LittleEndian.PutUint32(resp[68:], action)
	writeFileTimes(resp[72:], info)
	binary.LittleEndian.PutUint64(resp[104:], uint64(fileSizeOf(info)))
	binary.LittleEndian.PutUint64(resp[112:], uint64(fileSizeOf(info)))
	binary.LittleEndian.PutUint32(resp[120:], attrsOf(info))
	binary.LittleEndian.PutUint64(resp[128:], fid)
	binary.LittleEndian.PutUint64(resp[136:], fid)
	_ = attrs
	return resp
}

func writeFileTimes(dst []byte, info os.FileInfo) {
	var t uint64 = 116444736000000000
	if info != nil {
		t = uint64(info.ModTime().UnixNano()/100) + 116444736000000000
	}
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(dst[i*8:], t)
	}
}

func fileSizeOf(info os.FileInfo) int64 {
	if info == nil {
		return 0
	}
	return info.Size()
}

func attrsOf(info os.FileInfo) uint32 {
	if info == nil {
		return 0x80
	}
	if info.IsDir() {
		return 0x10
	}
	return 0x80
}

// ---------- CLOSE ----------

func (s *SMB2Server) onClose(req []byte, sess *smbSession) []byte {
	fid := binary.LittleEndian.Uint64(req[64+8:])
	h := sess.handles[fid]
	var info os.FileInfo
	if h != nil {
		info, _ = os.Stat(h.path)
		_ = h.f.Close()
		delete(sess.handles, fid)
		if h.deleteOn && !s.readOnly {
			if h.isDir {
				_ = os.Remove(h.path)
			} else {
				_ = os.Remove(h.path)
			}
		}
	}
	resp := newResponse(req, stSuccess, 60)
	binary.LittleEndian.PutUint16(resp[64:], 60)
	writeFileTimes(resp[72:], info)
	binary.LittleEndian.PutUint64(resp[104:], uint64(fileSizeOf(info)))
	binary.LittleEndian.PutUint64(resp[112:], uint64(fileSizeOf(info)))
	binary.LittleEndian.PutUint32(resp[120:], attrsOf(info))
	return resp
}

// ---------- READ / WRITE ----------

func (s *SMB2Server) onRead(req []byte, sess *smbSession) []byte {
	length := int(binary.LittleEndian.Uint32(req[64+4:]))
	offset := int64(binary.LittleEndian.Uint64(req[64+8:]))
	fid := binary.LittleEndian.Uint64(req[64+16:])
	h := sess.handles[fid]
	if h == nil {
		return errorResponse(req, stFileClosed)
	}
	if length > 1<<20 {
		length = 1 << 20
	}
	buf := make([]byte, length)
	n, err := h.f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return errorResponse(req, stInvalidParameter)
	}
	resp := newResponse(req, stSuccess, 16+n)
	binary.LittleEndian.PutUint16(resp[64:], 17)
	resp[66] = 80
	binary.LittleEndian.PutUint32(resp[68:], uint32(n))
	binary.LittleEndian.PutUint32(resp[72:], 0)
	copy(resp[80:], buf[:n])
	return resp
}

func (s *SMB2Server) onWrite(req []byte, sess *smbSession) []byte {
	dataOff := int(binary.LittleEndian.Uint16(req[64+2:]))
	length := int(binary.LittleEndian.Uint32(req[64+4:]))
	offset := int64(binary.LittleEndian.Uint64(req[64+8:]))
	fid := binary.LittleEndian.Uint64(req[64+16:])
	if s.readOnly {
		return errorResponse(req, stAccessDenied)
	}
	h := sess.handles[fid]
	if h == nil {
		return errorResponse(req, stFileClosed)
	}
	if dataOff+length > len(req) {
		return errorResponse(req, stInvalidParameter)
	}
	if _, err := h.f.WriteAt(req[dataOff:dataOff+length], offset); err != nil {
		return errorResponse(req, stDiskFull)
	}
	resp := newResponse(req, stSuccess, 16)
	binary.LittleEndian.PutUint16(resp[64:], 17)
	binary.LittleEndian.PutUint32(resp[68:], uint32(length))
	return resp
}

// ---------- QUERY_DIRECTORY ----------

func (s *SMB2Server) onQueryDirectory(req []byte, sess *smbSession) []byte {
	class := req[64+2]
	flags := req[64+3]
	fid := binary.LittleEndian.Uint64(req[64+8:])
	nameOff := int(binary.LittleEndian.Uint16(req[64+24:]))
	nameLen := int(binary.LittleEndian.Uint16(req[64+26:]))
	outMax := int(binary.LittleEndian.Uint32(req[64+28:]))
	pattern := "*"
	if nameLen > 0 && nameOff+nameLen <= len(req) {
		pattern = fromUTF16(req[nameOff : nameOff+nameLen])
	}
	h := sess.handles[fid]
	if h == nil || !h.isDir {
		return errorResponse(req, stInvalidParameter)
	}
	if flags&0x01 != 0 { // RESTART_SCANS
		h.dirPos = 0
	}
	if class != 0x25 && class != 0x24 && class != 0x26 && class != 0x0C && class != 0x02 {
		return errorResponse(req, stNotSupported)
	}
	if outMax > 1<<20 {
		outMax = 1 << 20
	}
	buf := make([]byte, 0, outMax)
	var starts []int
	for h.dirPos < len(h.dirAll) {
		entry := h.dirAll[h.dirPos]
		if !matchPattern(entry.Name(), pattern) {
			h.dirPos++
			continue
		}
		rec := encodeDirEntry(class, h.path, entry)
		if len(buf)+len(rec) > outMax && len(buf) > 0 {
			break
		}
		starts = append(starts, len(buf))
		buf = append(buf, rec...)
		h.dirPos++
		if flags&0x02 != 0 { // RETURN_SINGLE_ENTRY
			break
		}
	}
	// 每条记录的 NextEntryOffset 等于自身长度，最后一条为 0
	for i, start := range starts {
		if i+1 < len(starts) {
			binary.LittleEndian.PutUint32(buf[start:], uint32(starts[i+1]-start))
		} else {
			binary.LittleEndian.PutUint32(buf[start:], 0)
		}
	}
	if len(buf) == 0 {
		return errorResponse(req, stNoMoreFiles)
	}
	if smbDebug() {
		smbLogf("QDIR class=0x%x flags=0x%x outMax=%d total=%d head=%x", class, flags, outMax, len(buf), buf[:min(24, len(buf))])
	}
	resp := newResponse(req, stSuccess, 8+len(buf))
	binary.LittleEndian.PutUint16(resp[64:], 9)
	binary.LittleEndian.PutUint16(resp[66:], 72)
	binary.LittleEndian.PutUint32(resp[68:], uint32(len(buf)))
	copy(resp[72:], buf)
	return resp
}

func encodeDirEntry(class byte, dir string, entry os.DirEntry) []byte {
	info, err := entry.Info()
	if err != nil {
		info = nil
	}
	name := utf16le(entry.Name())
	base := 0
	switch class {
	case 0x25: // FileIdBothDirectoryInformation
		base = 104
	case 0x24: // FileBothDirectoryInformation
		base = 94
	case 0x26: // FileIdFullDirectoryInformation
		base = 80
	case 0x0C: // FileNamesInformation
		base = 12
	case 0x02: // FileDirectoryInformation
		base = 64
	}
	rec := make([]byte, base+len(name))
	binary.LittleEndian.PutUint64(rec[8:], 116444736000000000) // creation
	if info != nil {
		t := uint64(info.ModTime().UnixNano()/100) + 116444736000000000
		binary.LittleEndian.PutUint64(rec[8:], t)
		binary.LittleEndian.PutUint64(rec[16:], t)
		binary.LittleEndian.PutUint64(rec[24:], t)
		binary.LittleEndian.PutUint64(rec[32:], t)
	}
	switch class {
	case 0x25, 0x24, 0x26, 0x02:
		size := uint64(0)
		attrs := uint32(0x80)
		if info != nil {
			size = uint64(info.Size())
			attrs = attrsOf(info)
		}
		if class == 0x25 || class == 0x02 {
			binary.LittleEndian.PutUint64(rec[40:], size)
			binary.LittleEndian.PutUint64(rec[48:], size)
			binary.LittleEndian.PutUint32(rec[56:], attrs)
			binary.LittleEndian.PutUint32(rec[60:], uint32(len(name)))
		} else if class == 0x24 {
			binary.LittleEndian.PutUint64(rec[40:], size)
			binary.LittleEndian.PutUint64(rec[48:], size)
			binary.LittleEndian.PutUint32(rec[56:], attrs)
			binary.LittleEndian.PutUint32(rec[60:], uint32(len(name)))
		} else { // 0x26
			binary.LittleEndian.PutUint64(rec[40:], size)
			binary.LittleEndian.PutUint64(rec[48:], size)
			binary.LittleEndian.PutUint32(rec[56:], attrs)
			binary.LittleEndian.PutUint32(rec[60:], uint32(len(name)))
		}
	case 0x0C:
		binary.LittleEndian.PutUint32(rec[0:], 0)
		binary.LittleEndian.PutUint32(rec[8:], uint32(len(name)))
	}
	copy(rec[base:], name)
	return rec
}

// ---------- QUERY_INFO / SET_INFO ----------

func (s *SMB2Server) onQueryInfo(req []byte, sess *smbSession) []byte {
	infoType := req[64+2]
	class := req[64+3]
	outMax := int(binary.LittleEndian.Uint32(req[64+4:]))
	fid := binary.LittleEndian.Uint64(req[64+32:])
	h := sess.handles[fid]
	if h == nil {
		return errorResponse(req, stFileClosed)
	}
	info, err := os.Stat(h.path)
	if err != nil {
		return errorResponse(req, stNotFound)
	}
	var payload []byte
	if infoType == 1 { // file info
		switch class {
		case 0x05: // FileStandardInformation
			payload = make([]byte, 24)
			binary.LittleEndian.PutUint64(payload[0:], uint64(info.Size()))
			binary.LittleEndian.PutUint64(payload[8:], uint64(info.Size()))
			binary.LittleEndian.PutUint32(payload[16:], 1)
			if info.IsDir() {
				payload[21] = 1
			}
		case 0x04: // FileBasicInformation
			payload = make([]byte, 40)
			writeFileTimes(payload, info)
			binary.LittleEndian.PutUint32(payload[32:], attrsOf(info))
		case 0x34: // FileNetworkOpenInformation
			payload = make([]byte, 56)
			writeFileTimes(payload, info)
			binary.LittleEndian.PutUint64(payload[32:], uint64(info.Size()))
			binary.LittleEndian.PutUint64(payload[40:], uint64(info.Size()))
			binary.LittleEndian.PutUint32(payload[48:], attrsOf(info))
		case 0x0E: // FileInternalInformation
			payload = make([]byte, 8)
		case 0x0F: // FileEaInformation
			payload = make([]byte, 4)
		case 0x10: // FileAccessInformation
			payload = make([]byte, 4)
			binary.LittleEndian.PutUint32(payload[0:], 0x001F01FF)
		case 0x11: // FilePositionInformation
			payload = make([]byte, 8)
		case 0x12: // FileModeInformation
			payload = make([]byte, 4)
		default:
			return errorResponse(req, stNotSupported)
		}
	} else if infoType == 2 { // filesystem info
		switch class {
		case 0x03: // FileFsSizeInformation
			payload = make([]byte, 24)
			total, free := s.diskSpace()
			binary.LittleEndian.PutUint64(payload[0:], total/4096)
			binary.LittleEndian.PutUint64(payload[8:], free/4096)
			binary.LittleEndian.PutUint32(payload[16:], 4096)
			binary.LittleEndian.PutUint32(payload[20:], 1)
		case 0x07: // FileFsFullSizeInformation
			payload = make([]byte, 32)
			total, free := s.diskSpace()
			binary.LittleEndian.PutUint64(payload[0:], total/4096)
			binary.LittleEndian.PutUint64(payload[8:], free/4096)
			binary.LittleEndian.PutUint64(payload[16:], free/4096)
			binary.LittleEndian.PutUint32(payload[24:], 4096)
			binary.LittleEndian.PutUint32(payload[28:], 1)
		case 0x05: // FileFsAttributeInformation
			name := utf16le("NTFS")
			payload = make([]byte, 12+len(name))
			binary.LittleEndian.PutUint32(payload[0:], 0x00000003)
			binary.LittleEndian.PutUint32(payload[4:], 255)
			binary.LittleEndian.PutUint32(payload[8:], uint32(len(name)))
			copy(payload[12:], name)
		default:
			return errorResponse(req, stNotSupported)
		}
	} else {
		return errorResponse(req, stNotSupported)
	}
	if outMax > 0 && len(payload) > outMax {
		payload = payload[:outMax]
	}
	resp := newResponse(req, stSuccess, 8+len(payload))
	binary.LittleEndian.PutUint16(resp[64:], 9)
	binary.LittleEndian.PutUint16(resp[66:], 72)
	binary.LittleEndian.PutUint32(resp[68:], uint32(len(payload)))
	copy(resp[72:], payload)
	return resp
}

func (s *SMB2Server) onSetInfo(req []byte, sess *smbSession) []byte {
	class := req[64+3]
	length := int(binary.LittleEndian.Uint32(req[64+4:]))
	off := int(binary.LittleEndian.Uint16(req[64+8:]))
	fid := binary.LittleEndian.Uint64(req[64+24:])
	h := sess.handles[fid]
	if h == nil {
		return errorResponse(req, stFileClosed)
	}
	if off+length > len(req) {
		return errorResponse(req, stInvalidParameter)
	}
	data := req[off : off+length]
	switch class {
	case 0x0D: // FileDispositionInformation：标记删除
		if s.readOnly {
			return errorResponse(req, stAccessDenied)
		}
		if len(data) >= 1 && data[0] != 0 {
			h.deleteOn = true
		} else {
			h.deleteOn = false
		}
		resp := newResponse(req, stSuccess, 8)
		binary.LittleEndian.PutUint16(resp[64:], 9)
		return resp
	case 0x0A: // FileRenameInformation
		if s.readOnly {
			return errorResponse(req, stAccessDenied)
		}
		if len(data) < 20 {
			return errorResponse(req, stInvalidParameter)
		}
		nlen := int(binary.LittleEndian.Uint32(data[16:]))
		if 20+nlen > len(data) {
			return errorResponse(req, stInvalidParameter)
		}
		newName := fromUTF16(data[20 : 20+nlen])
		treeID := binary.LittleEndian.Uint32(req[36:40])
		tree := sess.trees[treeID]
		if tree == nil {
			return errorResponse(req, stBadNetworkName)
		}
		target, err := s.resolve(tree.path, newName)
		if err != nil {
			return errorResponse(req, stObjectPathNotFound)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return errorResponse(req, stAccessDenied)
		}
		// 关闭本句柄再改名，避免 Windows 文件占用
		wasOpen := h.f != nil
		if wasOpen {
			_ = h.f.Close()
		}
		if err := os.Rename(h.path, target); err != nil {
			if wasOpen {
				h.f, _ = os.OpenFile(h.path, os.O_RDWR, 0o644)
			}
			if errors.Is(err, os.ErrExist) {
				return errorResponse(req, stObjectNameCollision)
			}
			return errorResponse(req, stAccessDenied)
		}
		h.path = target
		if wasOpen {
			h.f, _ = os.OpenFile(h.path, os.O_RDWR, 0o644)
		}
		resp := newResponse(req, stSuccess, 8)
		binary.LittleEndian.PutUint16(resp[64:], 9)
		return resp
	case 0x04: // FileBasicInformation
		resp := newResponse(req, stSuccess, 8)
		binary.LittleEndian.PutUint16(resp[64:], 9)
		return resp
	}
	return errorResponse(req, stNotSupported)
}

// ---------- 路径与工具 ----------

// resolve 把 SMB 路径（反斜杠分隔）映射到共享目录内，拒绝越界。
func (s *SMB2Server) resolve(root, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == `\` {
		return root, nil
	}
	name = strings.TrimPrefix(name, `\`)
	parts := strings.Split(name, `\`)
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || p == "." {
			continue
		}
		if p == ".." || strings.ContainsAny(p, ":\x00") {
			return "", fmt.Errorf("非法路径")
		}
		clean = append(clean, p)
	}
	full := filepath.Join(append([]string{root}, clean...)...)
	rel, err := filepath.Rel(root, full)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("越界")
	}
	return full, nil
}

func matchPattern(name, pattern string) bool {
	// 只支持 SMB 常见的 * 与 ? 两种通配
	pattern = strings.ToLower(pattern)
	lower := strings.ToLower(name)
	if pattern == "" || pattern == "*" || pattern == "*.*" {
		return true
	}
	ok, err := filepath.Match(pattern, lower)
	if err != nil {
		return true
	}
	return ok
}

func indexOf(hay, needle []byte) int {
	for i := 0; i+len(needle) <= len(hay); i++ {
		match := true
		for j := range needle {
			if hay[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[i*2:], v)
	}
	return out
}

func fromUTF16(b []byte) string {
	n := len(b) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}

func hmacMD5(key, data []byte) []byte {
	h := hmac.New(md5.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func (s *SMB2Server) diskSpace() (uint64, uint64) {
	var total, free uint64 = 1 << 40, 1 << 38
	if u, f, ok := diskFree(s.root); ok {
		total, free = u, f
	}
	return total, free
}
