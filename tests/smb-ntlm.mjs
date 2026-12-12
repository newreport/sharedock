/**
 * 验收脚本用的 NTLMv2 补丁。
 *
 * 为什么必须打这个补丁：@marsaud/smb2 依赖的 ntlm@0.1.3 只会算 NTLMv1，
 * 也不认 SPNEGO 包裹的 challenge；Windows Server 2025 只接受 NTLMv2，
 * 所以裸库直连会得到 STATUS_INVALID_PARAMETER。现代 SMB 客户端运行时都会补这一层，
 * 验收脚本也必须补，否则测的不是真实链路。
 *
 * 注意：这里必须用 createRequire 拿到客户端目录里同一个 ntlm 模块实例，
 * 原地替换才会对 @marsaud/smb2 生效。
 */
import { createHmac, randomBytes } from 'node:crypto'
import { hostname } from 'node:os'

const ESS_FLAG = 0x0008_0000
const TYPE3_FLAGS = 0x0008_8201

let installed = false

function hmacMd5(key, data) {
  return createHmac('md5', key).update(data).digest()
}

export function unwrapSpnego(buffer) {
  const buf = Buffer.from(buffer)
  if (buf.length >= 8 && buf.subarray(0, 8).toString('latin1') === 'NTLMSSP\0') return buf
  const magic = buf.indexOf('NTLMSSP', 0, 'latin1')
  return magic >= 0 ? buf.subarray(magic) : buf
}

function readTargetInfo(type2) {
  if (type2.length < 48) return Buffer.from([0, 0, 0, 0])
  const length = type2.readUInt16LE(40)
  const offset = type2.readUInt32LE(44)
  if (length < 4 || offset + length > type2.length) return Buffer.from([0, 0, 0, 0])
  return Buffer.from(type2.subarray(offset, offset + length))
}

function writeSecurityBuffer(buf, offset, length, dataOffset) {
  buf.writeUInt16LE(length, offset)
  buf.writeUInt16LE(length, offset + 2)
  buf.writeUInt32LE(dataOffset, offset + 4)
}

function buildType3(md4, username, host, domain, serverChallenge, password, targetInfo) {
  const ntHash = Buffer.from(md4.arrayBuffer(Buffer.from(password, 'utf16le')))
  const v2Hash = hmacMd5(ntHash, Buffer.from(username.toUpperCase() + domain, 'utf16le'))

  const clientChallenge = randomBytes(8)
  const timestamp = Buffer.alloc(8)
  timestamp.writeBigUInt64LE((BigInt(Date.now()) + 11_644_473_600_000n) * 10_000n)

  const blob = Buffer.concat([
    Buffer.from([1, 1, 0, 0]),
    Buffer.alloc(4),
    timestamp,
    clientChallenge,
    Buffer.alloc(4),
    targetInfo
  ])
  const ntResponse = Buffer.concat([hmacMd5(v2Hash, Buffer.concat([serverChallenge, blob])), blob])
  const lmResponse = Buffer.concat([
    hmacMd5(v2Hash, Buffer.concat([serverChallenge, clientChallenge])),
    clientChallenge
  ])

  const domainBytes = Buffer.from(domain, 'utf16le')
  const userBytes = Buffer.from(username, 'utf16le')
  const workstation = Buffer.from((hostname() || host).toUpperCase(), 'utf16le')

  let offset = 64
  const lmOffset = offset
  offset += lmResponse.length
  const ntOffset = offset
  offset += ntResponse.length
  const domainOffset = offset
  offset += domainBytes.length
  const userOffset = offset
  offset += userBytes.length
  const workstationOffset = offset
  offset += workstation.length

  const out = Buffer.alloc(offset)
  out.write('NTLMSSP\0', 0, 'latin1')
  out.writeUInt8(3, 8)
  writeSecurityBuffer(out, 12, lmResponse.length, lmOffset)
  writeSecurityBuffer(out, 20, ntResponse.length, ntOffset)
  writeSecurityBuffer(out, 28, domainBytes.length, domainOffset)
  writeSecurityBuffer(out, 36, userBytes.length, userOffset)
  writeSecurityBuffer(out, 44, workstation.length, workstationOffset)
  writeSecurityBuffer(out, 52, 0, 0)
  out.writeUInt32LE(TYPE3_FLAGS, 60)

  lmResponse.copy(out, lmOffset)
  ntResponse.copy(out, ntOffset)
  domainBytes.copy(out, domainOffset)
  userBytes.copy(out, userOffset)
  workstation.copy(out, workstationOffset)
  return out
}

/** @param {NodeRequire} req  指向客户端依赖目录（tests/）的 require */
export function installNtlmV2(req) {
  if (installed) return
  installed = true

  const ntlm = req('ntlm')
  const md4 = req('js-md4')
  const targetInfoByChallenge = new Map()

  const originalType1 = ntlm.encodeType1
  ntlm.encodeType1 = (host, domain) => {
    const buf = Buffer.from(originalType1(host, domain))
    buf.writeUInt32LE((buf.readUInt32LE(12) | ESS_FLAG) >>> 0, 12)
    return buf
  }

  ntlm.decodeType2 = (raw) => {
    const type2 = unwrapSpnego(raw)
    if (type2.length < 32) throw new Error('NTLM Type2 响应过短')
    const challenge = Buffer.from(type2.subarray(24, 32))
    targetInfoByChallenge.set(challenge.toString('hex'), readTargetInfo(type2))
    return challenge
  }

  ntlm.encodeType3 = (username, host, domain, serverChallenge, password) => {
    const challenge = Buffer.from(serverChallenge)
    const targetInfo = targetInfoByChallenge.get(challenge.toString('hex')) ?? Buffer.from([0, 0, 0, 0])
    return buildType3(md4, username, host, domain, challenge, password, targetInfo)
  }
}