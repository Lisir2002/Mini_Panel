// 构建后为每个 js/css 生成 .gz 预压缩文件，服务端直接发送，避免运行时压缩与 chunked 卡顿
import fs from 'node:fs'
import path from 'node:path'
import zlib from 'node:zlib'

const dir = path.resolve('dist/assets')
if (!fs.existsSync(dir)) process.exit(0)

let total = 0, saved = 0
for (const name of fs.readdirSync(dir)) {
  if (!/\.(js|css|svg|html)$/.test(name)) continue
  const src = path.join(dir, name)
  const buf = fs.readFileSync(src)
  const gz = zlib.gzipSync(buf, { level: 9 })
  fs.writeFileSync(src + '.gz', gz)
  total += buf.length
  saved += gz.length
  console.log(`${name}: ${buf.length} -> ${gz.length} 字节`)
}
console.log(`预压缩完成，合计 ${total} -> ${saved} 字节`)
