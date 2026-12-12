/**
 * ShareDock 端到端验收脚本。
 *
 * 关键点：用的不是 curl，而是**真正的客户端库**（webdav / basic-ftp / @marsaud/smb2），
 * 也就是远程挂载类客户端读共享目录时跑的那套代码。
 * 服务端通了、客户端不通，这个脚本就会红。
 *
 * 用法（在仓库根目录执行）：
 *   1. 先在 tests 目录 npm install 装好客户端依赖
 *   2. 起服务：build\ShareDock-console.exe -nogui -runfor 120 -config tests\test-config.json
 *   3. node tests/e2e.mjs
 *
 * 可用环境变量覆盖：SD_CLIENT_DIR / SD_HOST / SD_USER / SD_PASS / SD_DAV / SD_FTP / SD_SMB / SD_SHARE
 */
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import { Readable, Writable } from 'node:stream'
import path from 'node:path'

const CLIENT_DIR = process.env.SD_CLIENT_DIR || import.meta.dirname
const require = createRequire(path.join(CLIENT_DIR, 'package.json'))

const ftpLib = require('basic-ftp')
const SMB2 = require('@marsaud/smb2')
const webdavLib = await import(pathToFileURL(require.resolve('webdav')).href)
const { installNtlmV2 } = await import('./smb-ntlm.mjs')

const HOST = process.env.SD_HOST || '127.0.0.1'
const USER = process.env.SD_USER || 'sharedock'
const PASS = process.env.SD_PASS || 'ShareDock@2026'
const DAV_PORT = Number(process.env.SD_DAV || 8090)
const FTP_PORT = Number(process.env.SD_FTP || 2121)
const SMB_PORT = Number(process.env.SD_SMB || 1445)
const SMB_SHARE = process.env.SD_SHARE || 'ShareDockTest'

let passed = 0
let failed = 0

function ok(name, extra) {
  passed += 1
  console.log(`  OK   ${name}${extra ? '  →  ' + extra : ''}`)
}
function bad(name, err) {
  failed += 1
  console.log(`  FAIL ${name}  →  ${err && err.message ? err.message : err}`)
}
async function step(name, fn) {
  try {
    const extra = await fn()
    ok(name, typeof extra === 'string' ? extra : '')
  } catch (error) {
    bad(name, error)
  }
}

function pickFile(items, predicate) {
  const hit = items.find(predicate)
  if (!hit) throw new Error('目录里没有符合条件的目标文件')
  return hit
}

/** 把 @marsaud/smb2 的回调风格包成 Promise。 */
function call(fn) {
  return new Promise((resolve, reject) => {
    fn((error, result) => (error ? reject(error) : resolve(result)))
  })
}

// ─────────────────────────── WebDAV ───────────────────────────
console.log('\n[WebDAV]  http://%s:%d/', HOST, DAV_PORT)
const dav = webdavLib.createClient(`http://${HOST}:${DAV_PORT}/`, {
  username: USER,
  password: PASS,
  authType: webdavLib.AuthType.Auto
})

let davFiles = []
await step('PROPFIND 列根目录', async () => {
  const items = await dav.getDirectoryContents('')
  davFiles = items.filter((item) => item.type === 'file')
  const dirs = items.filter((item) => item.type === 'directory').length
  if (items.length === 0) throw new Error('列表为空')
  return `${items.length} 项（目录 ${dirs} / 文件 ${davFiles.length}）`
})

await step('PROPFIND Depth 0 看单个文件', async () => {
  const file = pickFile(davFiles, (f) => f.basename.endsWith('.txt'))
  const stat = await dav.stat(file.filename)
  if (!stat.size) throw new Error('拿不到文件大小')
  return `${stat.basename} ${stat.size} 字节`
})

await step('GET 整包读', async () => {
  const file = pickFile(davFiles, (f) => f.basename.endsWith('.txt'))
  const buf = await dav.getFileContents(file.filename)
  if (!buf || buf.length === 0) throw new Error('内容为空')
  return `${buf.length} 字节`
})

await step('GET 范围读（Range 头）', async () => {
  const file = pickFile(davFiles, (f) => f.basename.endsWith('.txt'))
  const stream = dav.createReadStream(file.filename, { range: { start: 0, end: 15 } })
  const chunks = []
  for await (const chunk of stream) chunks.push(Buffer.from(chunk))
  const buf = Buffer.concat(chunks)
  if (buf.length === 0) throw new Error('范围读没有数据')
  if (buf.length > 16) throw new Error(`范围读超出请求长度：${buf.length}`)
  return `${buf.length} 字节`
})

await step('PUT 写入 + 读回 + DELETE', async () => {
  const name = '__sharedock_dav.txt'
  await dav.putFileContents(name, 'sharedock webdav roundtrip')
  const back = await dav.getFileContents(name, { format: 'text' })
  await dav.deleteFile(name)
  if (String(back).indexOf('roundtrip') < 0) throw new Error('读回内容不一致')
  return '写入 / 读回 / 删除 均成功'
})

// ─────────────────────────── FTP ───────────────────────────
console.log('\n[FTP]  %s:%d', HOST, FTP_PORT)
const ftp = new ftpLib.Client(15000)
await step('登录 + LIST 根目录', async () => {
  await ftp.access({ host: HOST, port: FTP_PORT, user: USER, password: PASS, secure: false })
  const list = await ftp.list('/')
  if (list.length === 0) throw new Error('目录为空')
  return `${list.length} 项（示例：${list[0].name}）`
})

let ftpFiles = []
await step('LIST 识别类型与大小', async () => {
  ftpFiles = (await ftp.list('/')).filter((info) => !info.isDirectory)
  if (ftpFiles.length === 0) throw new Error('没有文件条目')
  const f = ftpFiles.find((i) => i.name.endsWith('.txt')) || ftpFiles[0]
  if (!f.size) throw new Error(`文件 ${f.name} 的 size 为 0，LIST 解析会失败`)
  return `${f.name} ${f.size} 字节`
})

await step('SIZE 取文件大小', async () => {
  const f = ftpFiles.find((i) => i.name.endsWith('.txt')) || ftpFiles[0]
  const size = await ftp.size(f.name)
  if (!size) throw new Error('SIZE 返回 0')
  return `${size} 字节`
})

await step('RETR 整包下载', async () => {
  const f = ftpFiles.find((i) => i.name.endsWith('.txt')) || ftpFiles[0]
  const chunks = []
  const sink = new Writable({
    write(chunk, _enc, cb) {
      chunks.push(Buffer.from(chunk))
      cb()
    }
  })
  await ftp.downloadTo(sink, f.name)
  const buf = Buffer.concat(chunks)
  if (buf.length === 0) throw new Error('下载内容为空')
  return `${buf.length} 字节`
})

await step('REST + RETR 范围读（扫描器读文件头用）', async () => {
  const f = ftpFiles.find((i) => i.name.endsWith('.txt')) || ftpFiles[0]
  const chunks = []
  const limit = 16
  let total = 0
  const sink = new Writable({
    write(chunk, _enc, cb) {
      const buf = Buffer.from(chunk)
      const take = buf.subarray(0, Math.max(0, limit - total))
      chunks.push(take)
      total += take.length
      cb(total >= limit ? new Error('__done__') : null)
    }
  })
  try {
    await ftp.downloadTo(sink, f.name, 0)
  } catch (error) {
    if (!(error instanceof Error) || error.message !== '__done__') throw error
  }
  if (total === 0) throw new Error('范围读没有数据')
  return `${total} 字节`
})

await step('STOR 上传 + DELE 删除', async () => {
  // 上一步的 REST 范围读是主动掐断数据连接结束的，basic-ftp 会因此关掉整条控制连接，
  // 所以这里必须用新客户端（阅读器读文件也是每文件一条独立连接）。
  const fresh = new ftpLib.Client(15000)
  try {
    await fresh.access({ host: HOST, port: FTP_PORT, user: USER, password: PASS, secure: false })
    const name = '__sharedock_ftp.txt'
    await fresh.uploadFrom(Readable.from([Buffer.from('sharedock ftp roundtrip')]), `/${name}`)
    const size = await fresh.size(`/${name}`)
    await fresh.remove(`/${name}`)
    if (!size) throw new Error('上传后 SIZE 为 0')
    return `上传 ${size} 字节后删除成功`
  } finally {
    fresh.close()
  }
})

ftp.close()

// ─────────────────────────── SMB ───────────────────────────
console.log('\n[SMB]   \\\\%s:%d\\%s', HOST, SMB_PORT, SMB_SHARE)
// 和阅读器一样，先装 NTLMv2 补丁，否则连 Windows 服务端只会得到 STATUS_INVALID_PARAMETER
installNtlmV2(require)
await step('建连 + 列根目录（一次拿名字/大小/目录标记）', async () => {
  const client = new SMB2({
    share: `\\\\${HOST}\\${SMB_SHARE}`,
    username: USER,
    domain: '',
    password: PASS,
    port: SMB_PORT
  })
  const items = await client.readdir('', { stats: true })
  if (!items || items.length === 0) throw new Error('目录为空')
  const files = items.filter((i) => !i.isDirectory())
  const sample = files.find((i) => i.name.endsWith('.txt')) || files[0]
  if (!sample || !sample.size) throw new Error('拿不到文件大小（EndofFile）')

  await step('SMB 读文件前 16 字节（open 报文 + range）', async () => {
    const chunks = []
    await new Promise((resolve, reject) => {
      client.createReadStream(sample.name, { start: 0, end: 15 }, (error, stream) => {
        if (error) return reject(error)
        stream.on('data', (chunk) => chunks.push(Buffer.from(chunk)))
        stream.on('error', reject)
        stream.on('end', resolve)
      })
    })
    if (chunks.length === 0) throw new Error('读取没有数据')
  })

  await step('SMB stat 单文件（扫描器拿 mtime/大小）', async () => {
    const info = await call((cb) => client.stat(sample.name, cb))
    if (!info) throw new Error('stat 没返回')
    if (!info.size) throw new Error('stat 拿不到大小')
  })

  await step('SMB 整包读（createReadStream 从头到尾）', async () => {
    const chunks = []
    await new Promise((resolve, reject) => {
      client.createReadStream(sample.name, (error, stream) => {
        if (error) return reject(error)
        stream.on('data', (chunk) => chunks.push(Buffer.from(chunk)))
        stream.on('error', reject)
        stream.on('end', resolve)
      })
    })
    const got = Buffer.concat(chunks).length
    if (got !== sample.size) throw new Error(`读出 ${got} 字节，应为 ${sample.size}`)
  })

  await step('SMB 子目录列目录（漫画测试目录）', async () => {
    const items = await call((cb) => client.readdir('漫画测试', { stats: true }, cb))
    if (!items) throw new Error('子目录没返回')
  })

  await step('SMB 写文件 + 读回 + 改名 + 删除', async () => {
    const name = `_验收-${Date.now()}.txt`
    const body = Buffer.from('sharedock smb write test', 'utf8')
    await new Promise((resolve, reject) => {
      client.createWriteStream(name, (error, stream) => {
        if (error) return reject(error)
        stream.on('error', reject)
        stream.on('finish', resolve)
        stream.end(body)
      })
    })
    const back = []
    await new Promise((resolve, reject) => {
      client.createReadStream(name, (error, stream) => {
        if (error) return reject(error)
        stream.on('data', (c) => back.push(Buffer.from(c)))
        stream.on('error', reject)
        stream.on('end', resolve)
      })
    })
    if (Buffer.concat(back).toString('utf8') !== body.toString('utf8')) {
      throw new Error('写回内容不一致')
    }
    const renamed = `_验收改名-${Date.now()}.txt`
    await call((cb) => client.rename(name, renamed, cb))
    const list = await call((cb) => client.readdir('', { stats: true }, cb))
    if (!list.some((i) => i.name === renamed)) throw new Error('改名后没找到新名字')
    await call((cb) => client.unlink(renamed, cb))
    const after = await call((cb) => client.readdir('', { stats: true }, cb))
    if (after.some((i) => i.name === renamed)) throw new Error('删除后仍然存在')
  })

  try {
    client.disconnect()
  } catch {
    /* 已断开时再断一次会抛，忽略 */
  }
  return `${items.length} 项（目录 ${items.filter((i) => i.isDirectory()).length}）`
})

await step('SMB 错误密码被拒绝（认证必须真的校验 NTLMv2）', async () => {
  const bad = new SMB2({
    share: `\\\\${HOST}\\${SMB_SHARE}`,
    username: USER,
    domain: '',
    password: 'wrong-password-123',
    port: SMB_PORT
  })
  let rejected = false
  try {
    await call((cb) => bad.readdir('', cb))
  } catch {
    rejected = true
  }
  try {
    bad.disconnect()
  } catch {
    /* ignore */
  }
  if (!rejected) throw new Error('错误密码竟然通过了')
})

// ─────────────────────────── 汇总 ───────────────────────────
console.log(`\n结果：${passed} 通过 / ${failed} 失败`)
process.exit(failed === 0 ? 0 : 1)
