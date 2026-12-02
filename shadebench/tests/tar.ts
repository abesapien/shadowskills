/**
 * A minimal tar reader and writer for building test archives in memory.
 *
 * Tests use it to alter a recorded package tarball (and to craft hostile ones)
 * without extracting anything to disk. It handles plain ustar entries with
 * names up to 100 bytes, which is all the fixtures need.
 */
const BLOCK = 512;

export interface TarEntry {
  name: string;
  /** Type flag: "0" regular file, "1" hard link, "2" symbolic link, "5" directory. */
  type: string;
  data: Buffer;
  /** The entry exactly as stored: header block plus padded data. */
  raw: Buffer;
}

function text(block: Buffer, start: number, length: number): string {
  const field = block.subarray(start, start + length);
  const end = field.indexOf(0);
  return field.subarray(0, end === -1 ? length : end).toString("utf8");
}

export function readTar(archive: Buffer): TarEntry[] {
  const entries: TarEntry[] = [];
  let offset = 0;
  while (offset + BLOCK <= archive.length) {
    const header = archive.subarray(offset, offset + BLOCK);
    if (header.every((byte) => byte === 0)) break;
    const size = parseInt(text(header, 124, 12).trim() || "0", 8);
    const stored = BLOCK + Math.ceil(size / BLOCK) * BLOCK;
    const prefix = text(header, 345, 155);
    entries.push({
      name: (prefix === "" ? "" : prefix + "/") + text(header, 0, 100),
      type: text(header, 156, 1) || "0",
      data: archive.subarray(offset + BLOCK, offset + BLOCK + size),
      raw: archive.subarray(offset, offset + stored),
    });
    offset += stored;
  }
  return entries;
}

/** One stored entry (header plus padded data) for `writeTar`. */
export function tarEntry(name: string, data: Buffer | string = "", options: { type?: string; linkname?: string } = {}): Buffer {
  const body = Buffer.from(data);
  if (Buffer.byteLength(name) > 100) throw new Error("tarEntry: name longer than 100 bytes: " + name);
  const header = Buffer.alloc(BLOCK);
  const octal = (value: number, width: number) => value.toString(8).padStart(width - 1, "0") + "\0";
  header.write(name, 0);
  header.write(octal(0o644, 8), 100);
  header.write(octal(0, 8), 108);  // uid
  header.write(octal(0, 8), 116);  // gid
  header.write(octal(body.length, 12), 124);
  header.write(octal(0, 12), 136); // mtime
  header.write(" ".repeat(8), 148); // checksum placeholder
  header.write(options.type ?? "0", 156);
  header.write(options.linkname ?? "", 157);
  header.write("ustar\0" + "00", 257);
  const checksum = header.reduce((total, byte) => total + byte, 0);
  header.write(checksum.toString(8).padStart(6, "0") + "\0 ", 148);
  return Buffer.concat([header, body, Buffer.alloc((BLOCK - (body.length % BLOCK)) % BLOCK)]);
}

export function writeTar(entries: Buffer[]): Buffer {
  return Buffer.concat([...entries, Buffer.alloc(2 * BLOCK)]);
}
