/**
 * The safe unpack of a release archive (skill design decision 31, amendment
 * 2026-12-20 §3): a `.zip`, a `.tar.gz` or a `.tgz`, into a new folder the
 * caller made. The archive is data from the internet. It is read by this
 * file's own readers, never by `unzip` or `tar`, so each rule below is one
 * this file applies, not one a program on the machine may or may not have.
 *
 * Refused, and nothing of the archive is kept:
 * - an entry whose path leaves the folder: an absolute path, a `..` part, a
 *   drive letter, a backslash, or a control character;
 * - a link, symbolic or hard;
 * - a device file, a FIFO, a socket, and any kind of entry this file does
 *   not name;
 * - two entries of one path, also when they differ only by the case of
 *   their letters or by their Unicode form (a Mac's disk reads them as one);
 * - more entries than `max_entries`, or more bytes unpacked than
 *   `max_unpacked_bytes`: the count is of the bytes written, not of the
 *   sizes the archive says;
 * - an encrypted or ZIP64 archive, and a compression other than "stored" or
 *   "deflate".
 *
 * Every file is written new (`wx`), readable and writable by the person
 * only: no mode bit of the archive is used, so nothing in it is made
 * executable. Nothing in it is run or sourced.
 */

import { createHash } from "node:crypto";
import { createReadStream, closeSync, fstatSync, lstatSync, mkdirSync, openSync, readdirSync, readSync, writeSync } from "node:fs";
import path from "node:path";
import { createGunzip, createInflateRaw } from "node:zlib";

/** Why an archive was refused: said to the person as it is. */
export class UnpackRefused extends Error {}

const refuse = (why) => {
  throw new UnpackRefused(why);
};

/** The kind of archive, by the file's name: `zip`, `tar.gz`, or null for a single file, read as it is. */
export function archiveKind(name) {
  const lower = String(name).toLowerCase();
  if (lower.endsWith(".zip")) return "zip";
  if (lower.endsWith(".tar.gz") || lower.endsWith(".tgz")) return "tar.gz";
  return null;
}

/** An entry's name shown in a refusal: one line, clipped. */
const shown = (name) => JSON.stringify(String(name).replace(/[\u0000-\u001f\u007f]/g, "?").slice(0, 120));

/**
 * An entry's path as parts inside the folder, or a refusal. A `.` part and a
 * `/` at the end (a folder) are dropped; anything that could leave the
 * folder is refused, never repaired.
 */
export function safeParts(name) {
  if (typeof name !== "string" || name === "") refuse("an entry has no name");
  if (/[\u0000-\u001f\u007f]/.test(name)) refuse(`an entry's name holds a control character: ${shown(name)}`);
  if (name.includes("\\")) refuse(`an entry's name holds a backslash: ${shown(name)}`);
  if (name.startsWith("/") || /^[A-Za-z]:/.test(name)) refuse(`an entry's path is absolute, so it leaves the folder: ${shown(name)}`);
  const parts = name.split("/").filter((part) => part !== "" && part !== ".");
  if (parts.includes("..")) refuse(`an entry's path has a ".." part, so it leaves the folder: ${shown(name)}`);
  if (parts.length === 0) return [];
  if (parts.some((part) => Buffer.byteLength(part) > 255) || parts.length > 64) refuse(`an entry's path is too long: ${shown(name)}`);
  return parts;
}

/**
 * The writer of one unpack: it counts entries and bytes against the limits,
 * and keeps each path it made, so a second entry of one path is refused.
 */
function writer(folder, limits) {
  let entries = 0;
  let bytes = 0;
  // The files and folders: a tar's extended headers are entries of the limit, and not something the archive holds.
  let held = 0;
  const made = new Map();
  const keyOf = (parts) => parts.join("/").normalize("NFC").toLowerCase();
  const count = () => {
    entries += 1;
    if (entries > limits.max_entries) refuse(`the archive holds more than ${limits.max_entries} entries`);
  };
  const folderOf = (parts) => {
    for (let depth = 1; depth <= parts.length; depth += 1) {
      const key = keyOf(parts.slice(0, depth));
      const kind = made.get(key);
      if (kind === "file") refuse(`an entry is inside a path that is a file: ${shown(parts.join("/"))}`);
      if (kind === undefined) {
        mkdirSync(path.join(folder, ...parts.slice(0, depth)), { mode: 0o700 });
        made.set(key, "folder");
      }
    }
  };
  return {
    folder(parts) {
      count();
      held += 1;
      folderOf(parts);
    },
    /** Opens a new file for an entry. Returns `{ write, close }`. */
    file(parts) {
      count();
      held += 1;
      if (parts.length === 0) refuse("an entry that is a file has no name");
      folderOf(parts.slice(0, -1));
      const key = keyOf(parts);
      if (made.has(key)) refuse(`two entries have one path: ${shown(parts.join("/"))}`);
      made.set(key, "file");
      // New, and the person's only: an archive's mode bits are never used.
      const fd = openSync(path.join(folder, ...parts), "wx", 0o600);
      return {
        write(chunk) {
          bytes += chunk.length;
          if (bytes > limits.max_unpacked_bytes) refuse(`the archive unpacks to more than ${limits.max_unpacked_bytes} bytes`);
          writeSync(fd, chunk);
        },
        close: () => closeSync(fd),
      };
    },
    /** An extended header or a long name of a tar: no file of its own, and still an entry and bytes of the limits (Codex, RK3 round 2). */
    meta(size) {
      count();
      bytes += size;
      if (bytes > limits.max_unpacked_bytes) refuse(`the archive unpacks to more than ${limits.max_unpacked_bytes} bytes`);
    },
    totals: () => ({ entries, bytes, held }),
  };
}

/* ---------------------------------- zip ---------------------------------- */

const S_IFMT = 0o170000;
const S_IFREG = 0o100000;
const S_IFDIR = 0o040000;
const S_IFLNK = 0o120000;

function readAt(fd, position, length) {
  const buffer = Buffer.alloc(length);
  let done = 0;
  while (done < length) {
    const read = readSync(fd, buffer, done, length - done, position + done);
    if (read === 0) refuse("the archive ends before its own records say it does");
    done += read;
  }
  return buffer;
}

/** CRC-32 as a zip uses it, with the value so far. Written out: `zlib.crc32` is newer than the Node the skill asks for. */
const CRC_TABLE = Uint32Array.from({ length: 256 }, (_, index) => {
  let value = index;
  for (let bit = 0; bit < 8; bit += 1) value = value & 1 ? (value >>> 1) ^ 0xedb88320 : value >>> 1;
  return value >>> 0;
});
function crc32(chunk, before = 0) {
  let value = ~before >>> 0;
  for (let index = 0; index < chunk.length; index += 1) value = CRC_TABLE[(value ^ chunk[index]) & 0xff] ^ (value >>> 8);
  return ~value >>> 0;
}

/** The largest central directory the reader holds in memory: a zip of 10,000 entries needs about 1 MB. */
const DIRECTORY_MAX = 64 * 1024 * 1024;

/** The entries of a zip, from its central directory: the one list every reader agrees on. */
function zipEntries(fd, size, limits) {
  // The end record is in the last 22 bytes, or before a comment of at most 65,535.
  const tailLength = Math.min(size, 22 + 65_535);
  if (tailLength < 22) refuse("the file is too short to be a zip");
  const tail = readAt(fd, size - tailLength, tailLength);
  let end = -1;
  for (let at = tail.length - 22; at >= 0; at -= 1) {
    if (tail.readUInt32LE(at) === 0x06054b50 && at + 22 + tail.readUInt16LE(at + 20) === tail.length) {
      end = at;
      break;
    }
  }
  if (end === -1) refuse("the file has no zip end record");
  const total = tail.readUInt16LE(end + 10);
  const directorySize = tail.readUInt32LE(end + 12);
  const directoryAt = tail.readUInt32LE(end + 16);
  if (tail.readUInt16LE(end + 4) !== 0 || tail.readUInt16LE(end + 6) !== 0 || tail.readUInt16LE(end + 8) !== total) refuse("the zip spans several disks");
  if (total === 0xffff || directorySize === 0xffffffff || directoryAt === 0xffffffff) refuse("the zip is a ZIP64 archive, which the skill does not read");
  if (total > limits.max_entries) refuse(`the archive holds more than ${limits.max_entries} entries`);
  if (directoryAt + directorySize > size - tailLength + end) refuse("the zip's directory is not where its end record says");
  // Held in memory whole: never more than its entries can need (Codex, RK3 round 2).
  if (directorySize > DIRECTORY_MAX) refuse("the zip's directory is too large");
  const directory = readAt(fd, directoryAt, directorySize);
  const entries = [];
  let at = 0;
  for (let index = 0; index < total; index += 1) {
    if (at + 46 > directory.length || directory.readUInt32LE(at) !== 0x02014b50) refuse("the zip's directory is damaged");
    const madeBy = directory.readUInt16LE(at + 4) >> 8;
    const flags = directory.readUInt16LE(at + 8);
    const method = directory.readUInt16LE(at + 10);
    const crc = directory.readUInt32LE(at + 16);
    const compressed = directory.readUInt32LE(at + 20);
    const uncompressed = directory.readUInt32LE(at + 24);
    const nameLength = directory.readUInt16LE(at + 28);
    const extraLength = directory.readUInt16LE(at + 30);
    const commentLength = directory.readUInt16LE(at + 32);
    const external = directory.readUInt32LE(at + 38);
    const offset = directory.readUInt32LE(at + 42);
    if (at + 46 + nameLength + extraLength + commentLength > directory.length) refuse("the zip's directory is damaged");
    const raw = directory.subarray(at + 46, at + 46 + nameLength);
    const name = raw.toString("utf8");
    // A name that is not UTF-8 reads back as other bytes: two such names could be one path.
    if (!Buffer.from(name, "utf8").equals(raw)) refuse("an entry's name is not UTF-8");
    if (flags & 0x1) refuse(`the zip is encrypted: ${shown(name)}`);
    if (compressed === 0xffffffff || uncompressed === 0xffffffff || offset === 0xffffffff) refuse("the zip is a ZIP64 archive, which the skill does not read");
    if (method !== 0 && method !== 8) refuse(`an entry uses a compression the skill does not read: ${shown(name)}`);
    // Unix (3) and macOS (19) keep the file's kind in the high 16 bits.
    const mode = madeBy === 3 || madeBy === 19 ? external >>> 16 : 0;
    const kind = mode & S_IFMT;
    if (kind === S_IFLNK) refuse(`the archive holds a link: ${shown(name)}`);
    if (kind !== 0 && kind !== S_IFREG && kind !== S_IFDIR) refuse(`the archive holds a device file or another special file: ${shown(name)}`);
    const isFolder = name.endsWith("/") || kind === S_IFDIR || (external & 0x10) !== 0;
    if (isFolder && (uncompressed !== 0 || compressed > 2)) refuse(`an entry is a folder and holds data: ${shown(name)}`);
    entries.push({ name, raw, flags, method, crc, compressed, uncompressed, offset, isFolder });
    at += 46 + nameLength + extraLength + commentLength;
  }
  // Each entry has its own data: entries that share one stretch of the file would be read again and again, far past the
  // file's size, while nothing is written (Antigravity, RK3).
  if (entries.reduce((sum, entry) => sum + entry.compressed, 0) > size) refuse("the zip's entries hold more data than the file has: entries share their data");
  return entries;
}

async function unpackZip(file, out, limits) {
  const fd = openSync(file, "r");
  try {
    const size = fstatSync(fd).size;
    const entries = zipEntries(fd, size, limits);
    for (const entry of entries) {
      const parts = safeParts(entry.name);
      if (entry.isFolder) {
        out.folder(parts);
        continue;
      }
      // The local header says where the data starts. Its name is the directory's: a zip that names an entry twice, two ways, is refused.
      const local = readAt(fd, entry.offset, 30);
      if (local.readUInt32LE(0) !== 0x04034b50) refuse(`an entry is not where the zip's directory says: ${shown(entry.name)}`);
      const nameLength = local.readUInt16LE(26);
      const localName = readAt(fd, entry.offset + 30, nameLength);
      if (!localName.equals(entry.raw)) refuse(`an entry has two names: ${shown(entry.name)}`);
      // The two records of an entry must say one thing: a reader that trusts the other one would unpack other bytes (Codex, RK3 round 1).
      const localFlags = local.readUInt16LE(6);
      if (localFlags & 0x1) refuse(`the zip is encrypted: ${shown(entry.name)}`);
      if (local.readUInt16LE(8) !== entry.method) refuse(`an entry's two records name two compressions: ${shown(entry.name)}`);
      // With a data descriptor (bit 3) the local sizes are zero, and the sizes are written after the data. Both records must say
      // whether there is one, and the one after the data must give the directory's sizes (Codex, RK3 round 3).
      const described = (localFlags & 0x8) !== 0;
      if (described !== ((entry.flags & 0x8) !== 0)) refuse(`an entry's two records name two layouts: ${shown(entry.name)}`);
      if (!described && (local.readUInt32LE(18) !== entry.compressed || local.readUInt32LE(22) !== entry.uncompressed)) refuse(`an entry's two records name two sizes: ${shown(entry.name)}`);
      if (!described && local.readUInt32LE(14) !== entry.crc) refuse(`an entry's two records name two CRCs: ${shown(entry.name)}`);
      const dataAt = entry.offset + 30 + nameLength + local.readUInt16LE(28);
      if (dataAt + entry.compressed > size) refuse(`an entry's data runs past the end of the file: ${shown(entry.name)}`);
      if (described) {
        const after = dataAt + entry.compressed;
        if (after + 12 > size) refuse(`an entry's data runs past the end of the file: ${shown(entry.name)}`);
        const descriptor = readAt(fd, after, Math.min(16, size - after));
        // The descriptor's signature is optional: with it or without it, the CRC and the sizes are the directory's.
        const says = (at) => descriptor.length >= at + 12 && descriptor.readUInt32LE(at) === entry.crc && descriptor.readUInt32LE(at + 4) === entry.compressed && descriptor.readUInt32LE(at + 8) === entry.uncompressed;
        if (!(says(0) || (descriptor.readUInt32LE(0) === 0x08074b50 && says(4)))) refuse(`an entry's two records name two sizes: ${shown(entry.name)}`);
      }
      const target = out.file(parts);
      try {
        let written = 0;
        let crc = 0;
        const take = (chunk) => {
          written += chunk.length;
          crc = crc32(chunk, crc);
          // Never more than the directory says: an entry that inflates past its own size is a bomb.
          if (written > entry.uncompressed) refuse(`an entry unpacks to more than the zip says: ${shown(entry.name)}`);
          target.write(chunk);
        };
        if (entry.compressed > 0) {
          const source = createReadStream(file, { start: dataAt, end: dataAt + entry.compressed - 1 });
          const stream = entry.method === 8 ? source.pipe(createInflateRaw()) : source;
          source.on("error", (error) => stream.destroy(error));
          try {
            for await (const chunk of stream) take(chunk);
          } catch (error) {
            source.destroy();
            if (error instanceof UnpackRefused) throw error;
            refuse(`an entry could not be unpacked: ${shown(entry.name)}`);
          }
        }
        if (written !== entry.uncompressed) refuse(`an entry unpacks to another size than the zip says: ${shown(entry.name)}`);
        // The zip's own check of each entry: with no checksum file of the release, it is the only one (Codex, RK3 round 4).
        if (crc !== entry.crc) refuse(`an entry is damaged, its CRC is not the one the zip says: ${shown(entry.name)}`);
      } finally {
        target.close();
      }
    }
  } finally {
    closeSync(fd);
  }
}

/* ---------------------------------- tar ---------------------------------- */

/** A NUL-ended text field of a tar header. */
const field = (block, at, length) => {
  const end = block.indexOf(0, at);
  return block.toString("utf8", at, end === -1 || end > at + length ? at + length : end);
};

/** An octal number field; a base-256 one (a size past 8 GB) is over every limit. */
function octal(block, at, length, what) {
  if (block[at] & 0x80) refuse(`the archive's ${what} is too large`);
  const text = block.toString("latin1", at, at + length).replace(/[\0 ]+$/, "").trim();
  if (text === "") return 0;
  if (!/^[0-7]+$/.test(text)) refuse("the archive's header is damaged");
  return Number.parseInt(text, 8);
}

function checksumOk(block) {
  let sum = 0;
  for (let index = 0; index < 512; index += 1) sum += index >= 148 && index < 156 ? 32 : block[index];
  return sum === octal(block, 148, 8, "checksum");
}

/** The records of a pax extended header: `path` and `size` are used, `linkpath` never reaches a link (a link is refused). */
function paxRecords(data) {
  const records = {};
  let at = 0;
  while (at < data.length) {
    const space = data.indexOf(0x20, at);
    if (space === -1) refuse("the archive's extended header is damaged");
    const digits = data.toString("latin1", at, space);
    const length = /^[0-9]{1,9}$/.test(digits) ? Number(digits) : NaN;
    if (!Number.isInteger(length) || length <= space - at + 1 || at + length > data.length) refuse("the archive's extended header is damaged");
    // A record is `<length> <key>=<value>` and a newline: one that is not is not read another way (Antigravity, RK3).
    if (data[at + length - 1] !== 0x0a) refuse("the archive's extended header is damaged");
    const record = data.toString("utf8", space + 1, at + length - 1);
    const equals = record.indexOf("=");
    if (equals <= 0) refuse("the archive's extended header is damaged");
    records[record.slice(0, equals)] = record.slice(equals + 1);
    at += length;
  }
  return records;
}

/** The longest extended header or long name the reader holds in memory. */
const META_MAX = 1024 * 1024;

async function unpackTarGz(file, out, limits) {
  const source = createReadStream(file);
  const stream = source.pipe(createGunzip());
  source.on("error", (error) => stream.destroy(error));
  let pending = Buffer.alloc(0);
  // What the next header's entry is read with: a pax header or a GNU long name before it.
  let next = {};
  let globalPax = false;
  let current = null; // { remaining, padding, target | meta }
  let ended = false;
  let zeros = 0;

  const header = (block) => {
    // The end mark is two blocks of zeros. One alone is a tar cut short, or not a tar's end (Codex, RK3 round 3).
    if (block.every((byte) => byte === 0)) {
      if (zeros === 1) ended = true;
      zeros += 1;
      return;
    }
    if (zeros > 0) refuse("the archive's header is damaged");
    if (!checksumOk(block)) refuse("the archive's header is damaged");
    const type = String.fromCharCode(block[156] || 0x30);
    const size = octal(block, 124, 12, "entry");
    const prefix = block.toString("latin1", 257, 263) === "ustar\0" ? field(block, 345, 155) : "";
    const plainName = `${prefix ? `${prefix}/` : ""}${field(block, 0, 100)}`;
    const padding = (512 - (size % 512)) % 512;
    if (type === "x" || type === "g" || type === "L") {
      if (size > META_MAX) refuse("the archive's extended header is too large");
      out.meta(size);
      globalPax = type === "g";
      current = { remaining: size, padding, meta: type, chunks: [] };
      return;
    }
    if (type === "K") refuse(`the archive holds a link: ${shown(next.path ?? plainName)}`);
    const name = next.path ?? plainName;
    const bytes = next.size ?? size;
    next = {};
    if (type === "1" || type === "2") refuse(`the archive holds a link: ${shown(name)}`);
    if (type === "3" || type === "4" || type === "6") refuse(`the archive holds a device file or another special file: ${shown(name)}`);
    if (type !== "0" && type !== "7" && type !== "5") refuse(`the archive holds an entry of a kind the skill does not read: ${shown(name)}`);
    const parts = safeParts(name);
    if (type === "5" || name.endsWith("/")) {
      if (bytes !== 0) refuse(`an entry is a folder and holds data: ${shown(name)}`);
      out.folder(parts);
      return;
    }
    const target = out.file(parts);
    if (bytes === 0) {
      target.close();
      return;
    }
    current = { remaining: bytes, padding: (512 - (bytes % 512)) % 512, target };
  };

  const finish = (entry) => {
    if (entry.target) {
      entry.target.close();
      return;
    }
    const data = Buffer.concat(entry.chunks);
    if (entry.meta === "L") next.path = data.toString("utf8").replace(/\0+$/, "");
    else if (globalPax) {
      // A global header's records would change every later entry. One that names a path, a link or a size is refused, so that
      // no other reader of this archive sees other files than this one; a comment, as `git archive` writes, is passed over.
      const records = paxRecords(data);
      for (const key of ["path", "linkpath", "size"]) if (records[key] !== undefined) refuse(`the archive's global header names a ${key} for every entry, which the skill does not read`);
    } else {
      const records = paxRecords(data);
      if (typeof records.path === "string") next.path = records.path;
      if (records.size !== undefined) {
        if (!/^\d{1,15}$/.test(records.size)) refuse("the archive's extended header is damaged");
        next.size = Number(records.size);
      }
    }
    globalPax = false;
  };

  try {
    // Every byte the gzip stream gives, headers and padding too: never more than the files' limit and a header for each entry.
    const streamMax = limits.max_unpacked_bytes + limits.max_entries * 1024 + META_MAX;
    let streamed = 0;
    for await (const chunk of stream) {
      streamed += chunk.length;
      if (streamed > streamMax) refuse(`the archive unpacks to more than ${limits.max_unpacked_bytes} bytes`);
      pending = pending.length === 0 ? chunk : Buffer.concat([pending, chunk]);
      for (;;) {
        // After the end mark nothing is an entry. The stream is still read to its end, inside the same limit: gzip checks its own
        // length and CRC only there, and a file cut short after the mark is not whole (Codex, RK3 rounds 1 and 4).
        if (ended) {
          pending = Buffer.alloc(0);
          break;
        }
        if (current && current.remaining > 0) {
          if (pending.length === 0) break;
          const part = pending.subarray(0, Math.min(pending.length, current.remaining));
          if (current.target) current.target.write(part);
          else current.chunks.push(Buffer.from(part));
          current.remaining -= part.length;
          pending = pending.subarray(part.length);
          continue;
        }
        if (current) {
          if (pending.length < current.padding) break;
          pending = pending.subarray(current.padding);
          const done = current;
          current = null;
          finish(done);
          continue;
        }
        if (pending.length < 512) break;
        const block = pending.subarray(0, 512);
        pending = pending.subarray(512);
        header(block);
      }
    }
  } catch (error) {
    source.destroy();
    if (error instanceof UnpackRefused) throw error;
    refuse("the archive could not be read as a gzip-compressed tar");
  } finally {
    if (current?.target) current.target.close();
    source.destroy();
    stream.destroy();
  }
  if (current) refuse("the archive ends in the middle of an entry");
  // A tar ends with blocks of zeros: one cut off after a whole entry has none, and is not taken as whole.
  if (!ended) refuse("the archive ends without its end mark: it is cut short");
}

/**
 * Unpacks `file` into `folder`, which the caller made new and empty.
 * Throws `UnpackRefused` with the reason; the caller removes the folder.
 *
 * @param {string} file the archive
 * @param {string} folder a new, empty folder
 * @param {"zip" | "tar.gz"} kind `archiveKind` of the file's name
 * @param {{ max_entries: number, max_unpacked_bytes: number }} limits `routes.json` `release_artifact`
 * @returns {Promise<{ entries: number, bytes: number }>}
 */
export async function unpackArchive(file, folder, kind, limits) {
  const out = writer(folder, limits);
  if (kind === "zip") await unpackZip(file, out, limits);
  else if (kind === "tar.gz") await unpackTarGz(file, out, limits);
  else refuse("the file is not a .zip, a .tar.gz or a .tgz");
  const totals = out.totals();
  if (totals.held === 0) refuse("the archive holds nothing");
  return { entries: totals.entries, bytes: totals.bytes };
}

/**
 * One SHA-256 for a whole unpacked folder: each file's path, size and
 * SHA-256, in a fixed order. Taken when the archive is unpacked, and again
 * before Syft reads the folder, so what is read is what the checked archive
 * held (Codex, RK3 round 1). Anything that is not a plain file or a folder
 * throws: the unpack makes no other kind.
 */
export function treeHash(folder) {
  const hash = createHash("sha256");
  const buffer = Buffer.alloc(1 << 20);
  const walk = (current, relative) => {
    for (const name of readdirSync(current).sort()) {
      const full = `${current}/${name}`;
      const inside = relative === "" ? name : `${relative}/${name}`;
      const stat = lstatSync(full);
      if (stat.isDirectory()) {
        hash.update(`d\0${inside}\n`);
        walk(full, inside);
      } else if (stat.isFile()) {
        const file = createHash("sha256");
        const fd = openSync(full, "r");
        try {
          for (let read = readSync(fd, buffer, 0, buffer.length, null); read > 0; read = readSync(fd, buffer, 0, buffer.length, null)) file.update(buffer.subarray(0, read));
        } finally {
          closeSync(fd);
        }
        hash.update(`f\0${inside}\0${stat.size}\0${file.digest("hex")}\n`);
      } else throw new Error(`${inside} is not a plain file or a folder`);
    }
  };
  walk(folder, "");
  return hash.digest("hex");
}
