// 零依赖的极简 ZIP 打包器（store 模式，无压缩）。
// 合规报告包都是文本文件，体积极小，压缩收益有限；store 模式实现简单、同步、无第三方依赖，
// 生成的是标准 ZIP（本地文件头 + 中央目录 + EOCD），Windows 资源管理器 / macOS 归档 / 7-Zip 均可直接解压。
// 文件名统一按 UTF-8 编码并设置通用标志位 11，避免中文文件名乱码。

export interface ZipEntry {
  name: string;
  content: string;
  /** 原始字节（如 PNG 图片）；提供时优先于 content 文本，用于把截图二进制打进 ZIP。 */
  bytes?: Uint8Array;
  mime?: string;
}

// CRC32 查找表（IEEE 802.3，ZIP 规范采用）
let CRC_TABLE: Uint32Array | null = null;
function crcTable(): Uint32Array {
  if (CRC_TABLE) return CRC_TABLE;
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  CRC_TABLE = t;
  return t;
}

function crc32(bytes: Uint8Array): number {
  const t = crcTable();
  let c = 0xFFFFFFFF;
  for (let i = 0; i < bytes.length; i++) c = t[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}

/** DOS 时间戳（ZIP 本地头使用） */
function dosTime(date: Date): { time: number; date: number } {
  const y = Math.max(1980, date.getFullYear());
  return {
    time: ((date.getHours() & 0x1F) << 11) | ((date.getMinutes() & 0x3F) << 5) | ((date.getSeconds() / 2) & 0x1F),
    date: (((y - 1980) & 0x7F) << 9) | (((date.getMonth() + 1) & 0x0F) << 5) | (date.getDate() & 0x1F),
  };
}

/**
 * 把若干文本条目打包成 ZIP，返回 Blob。
 * 用 UTF-8 编码正文；store 模式下压缩前后大小一致。
 */
export function makeZipBytes(entries: ZipEntry[]): Uint8Array {
  const enc = new TextEncoder();
  // 预先编码，避免重复计算
  const items = entries.map((e) => {
    const nameBytes = enc.encode(e.name);
    const dataBytes = e.bytes ?? enc.encode(e.content);
    return {
      nameBytes,
      dataBytes,
      crc: crc32(dataBytes),
      size: dataBytes.length,
      dos: dosTime(new Date()),
    };
  });

  // 估算总长度：每个条目 本地头(30+文件名+数据) + 中央目录头(46+文件名) + EOCD(22)
  const totalSize = items.reduce((n, it) =>
    n + 30 + it.nameBytes.length + it.size + 46 + it.nameBytes.length, 0) + 22;
  const buf = new ArrayBuffer(totalSize);
  const view = new DataView(buf);
  const bytes = new Uint8Array(buf);
  let off = 0;
  const u16 = (v: number) => { view.setUint16(off, v, true); off += 2; };
  const u32 = (v: number) => { view.setUint32(off, v, true); off += 4; };
  const put = (b: Uint8Array) => { bytes.set(b, off); off += b.length; };

  const offsets: number[] = [];
  // ---- 本地文件头 ----
  for (const it of items) {
    offsets.push(off);
    u32(0x04034b50);            // local file header signature
    u16(20);                    // version needed
    u16(0x0800);                // flags: UTF-8 filename
    u16(0);                     // compression: store
    u16(it.dos.time);
    u16(it.dos.date);
    u32(it.crc);
    u32(it.size);               // compressed size
    u32(it.size);               // uncompressed size
    u16(it.nameBytes.length);
    u16(0);                     // extra length
    put(it.nameBytes);
    put(it.dataBytes);
  }

  // ---- 中央目录 ----
  const cdStart = off;
  for (let i = 0; i < items.length; i++) {
    const it = items[i];
    u32(0x02014b50);            // central directory signature
    u16(20);                    // version made by
    u16(20);                    // version needed
    u16(0x0800);                // flags: UTF-8
    u16(0);                     // compression: store
    u16(it.dos.time);
    u16(it.dos.date);
    u32(it.crc);
    u32(it.size);
    u32(it.size);
    u16(it.nameBytes.length);
    u16(0);                     // extra length
    u16(0);                     // comment length
    u16(0);                     // disk number start
    u16(0);                     // internal attributes
    u32(0);                     // external attributes
    u32(offsets[i]);            // local header offset
    put(it.nameBytes);
  }
  const cdSize = off - cdStart;

  // ---- EOCD ----
  u32(0x06054b50);              // end of central directory signature
  u16(0);                       // disk number
  u16(0);                       // disk with central directory
  u16(items.length);            // entries on this disk
  u16(items.length);            // total entries
  u32(cdSize);
  u32(cdStart);
  u16(0);                       // comment length

  return new Uint8Array(buf);
}

/** 把若干条目打包成 ZIP，返回 Blob。 */
export function makeZip(entries: ZipEntry[]): Blob {
  const bytes = makeZipBytes(entries);
  return new Blob([bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer], { type: 'application/zip' });
}

/** 直接下载一个 ZIP 包 */
export function downloadZip(filename: string, entries: ZipEntry[]): void {
  const blob = makeZip(entries);
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; document.body.appendChild(a); a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
