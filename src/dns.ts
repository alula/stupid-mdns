import { parseIPv4, parseIPv6 } from "./ip.ts";

export const DNS_HEADER_LENGTH = 12;

export const DNS_CLASS_IN = 1;
export const DNS_CLASS_ANY = 255;
export const DNS_CLASS_CACHE_FLUSH = 0x8000;

export const DNS_TYPE_A = 1;
export const DNS_TYPE_AAAA = 28;
export const DNS_TYPE_ANY = 255;

export interface DnsHeader {
  id: number;
  flags: number;
  qdcount: number;
  ancount: number;
  nscount: number;
  arcount: number;
}

export interface DnsQuestion {
  name: string;
  qtype: number;
  qclass: number;
  qclassRaw: number;
  offset: number;
}

export interface DecodedName {
  name: string;
  offset: number;
}

export function normalizeHostname(hostname: string): string {
  const withoutTrailingDot = hostname.trim().replace(/\.$/, "");
  if (withoutTrailingDot.length === 0) {
    throw new Error("Hostname cannot be empty");
  }

  const withLocalSuffix = withoutTrailingDot.endsWith(".local")
    ? withoutTrailingDot
    : `${withoutTrailingDot}.local`;
  return withLocalSuffix.toLowerCase();
}

export function encodeHeader(
  id: number,
  flags: number,
  qdcount: number,
  ancount: number,
  nscount = 0,
  arcount = 0,
): Buffer {
  const buf = Buffer.allocUnsafe(DNS_HEADER_LENGTH);
  buf.writeUInt16BE(id & 0xffff, 0);
  buf.writeUInt16BE(flags & 0xffff, 2);
  buf.writeUInt16BE(qdcount & 0xffff, 4);
  buf.writeUInt16BE(ancount & 0xffff, 6);
  buf.writeUInt16BE(nscount & 0xffff, 8);
  buf.writeUInt16BE(arcount & 0xffff, 10);
  return buf;
}

export function decodeHeader(buf: Buffer): DnsHeader {
  if (buf.length < DNS_HEADER_LENGTH) {
    throw new Error("DNS packet too short for header");
  }

  return {
    id: buf.readUInt16BE(0),
    flags: buf.readUInt16BE(2),
    qdcount: buf.readUInt16BE(4),
    ancount: buf.readUInt16BE(6),
    nscount: buf.readUInt16BE(8),
    arcount: buf.readUInt16BE(10),
  };
}

export function encodeName(name: string): Buffer {
  const normalized = name.replace(/\.$/, "");
  if (normalized.length === 0) {
    return Buffer.from([0x00]);
  }

  const parts = normalized.split(".");
  const labels: Buffer[] = [];
  for (const part of parts) {
    const label = Buffer.from(part, "utf8");
    if (label.length === 0) {
      throw new Error(`Invalid empty DNS label in "${name}"`);
    }
    if (label.length > 63) {
      throw new Error(`DNS label too long in "${name}"`);
    }
    labels.push(Buffer.from([label.length]), label);
  }
  labels.push(Buffer.from([0x00]));
  return Buffer.concat(labels);
}

export function decodeName(buf: Buffer, offset: number): DecodedName {
  const labels: string[] = [];
  let cursor = offset;
  let jumped = false;
  let nextOffset = offset;
  let depth = 0;

  while (true) {
    if (cursor >= buf.length) {
      throw new Error("DNS name exceeds packet length");
    }

    if (++depth > 255) {
      throw new Error("DNS compression pointer loop detected");
    }

    const len = buf.readUInt8(cursor);
    if (len === 0) {
      if (!jumped) {
        nextOffset = cursor + 1;
      }
      break;
    }

    const isPointer = (len & 0xc0) === 0xc0;
    if (isPointer) {
      if (cursor + 1 >= buf.length) {
        throw new Error("Truncated DNS compression pointer");
      }
      const pointer = ((len & 0x3f) << 8) | buf.readUInt8(cursor + 1);
      if (pointer >= buf.length) {
        throw new Error("DNS compression pointer out of range");
      }
      if (!jumped) {
        nextOffset = cursor + 2;
      }
      cursor = pointer;
      jumped = true;
      continue;
    }

    if ((len & 0xc0) !== 0) {
      throw new Error("Unsupported DNS label encoding");
    }

    const start = cursor + 1;
    const end = start + len;
    if (end > buf.length) {
      throw new Error("Truncated DNS label");
    }

    labels.push(buf.toString("utf8", start, end));
    cursor = end;
    if (!jumped) {
      nextOffset = cursor;
    }
  }

  return { name: labels.join(".").toLowerCase(), offset: nextOffset };
}

export function encodeQuestion(name: string, qtype: number, qclass: number): Buffer {
  const qname = encodeName(name);
  const rest = Buffer.allocUnsafe(4);
  rest.writeUInt16BE(qtype & 0xffff, 0);
  rest.writeUInt16BE(qclass & 0xffff, 2);
  return Buffer.concat([qname, rest]);
}

export function decodeQuestion(buf: Buffer, offset: number): DnsQuestion {
  const decodedName = decodeName(buf, offset);
  if (decodedName.offset + 4 > buf.length) {
    throw new Error("Truncated DNS question");
  }

  const qtype = buf.readUInt16BE(decodedName.offset);
  const qclassRaw = buf.readUInt16BE(decodedName.offset + 2);
  const qclass = qclassRaw & 0x7fff;

  return {
    name: decodedName.name,
    qtype,
    qclassRaw,
    qclass,
    offset: decodedName.offset + 4,
  };
}

export function encodeResourceRecord(
  name: string,
  type: number,
  rrclass: number,
  ttl: number,
  rdata: Buffer,
): Buffer {
  const rrname = encodeName(name);
  const fixed = Buffer.allocUnsafe(10);
  fixed.writeUInt16BE(type & 0xffff, 0);
  fixed.writeUInt16BE(rrclass & 0xffff, 2);
  fixed.writeUInt32BE(ttl >>> 0, 4);
  fixed.writeUInt16BE(rdata.length & 0xffff, 8);
  return Buffer.concat([rrname, fixed, rdata]);
}

export function encodeIPv4(ip: string): Buffer {
  return parseIPv4(ip);
}

export function encodeIPv6(ip: string): Buffer {
  return parseIPv6(ip);
}
