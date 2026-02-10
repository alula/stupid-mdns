import { isIPv4, isIPv6, SocketAddress, type IPVersion } from "node:net";

export interface ParsedIpEndpoint {
  family: "ipv4" | "ipv6";
  address: string;
  port: number;
  bytes: Buffer;
}

const ERRORS = {
  INVALID_IPV4: "Invalid IPv4 address",
  INVALID_IPV6: "Invalid IPv6 address",
  INVALID_IP_ENDPOINT: "Invalid IP endpoint",
} as const;

function parseIPv4Impl(normalized: string): Buffer {
  const parts = normalized.split(".");
  if (parts.length !== 4) {
    throw new Error(ERRORS.INVALID_IPV4);
  }
  const octets = parts.map((part) => Number.parseInt(part, 10));
  for (const octet of octets) {
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) {
      throw new Error(ERRORS.INVALID_IPV4);
    }
  }
  return Buffer.from(octets);
}

function parseIPv6Impl(normalized: string): Buffer {
  const buffer = Buffer.alloc(16);

  const doubleColonIndex = normalized.indexOf("::");
  if (doubleColonIndex === -1) {
    const hextets = normalized.split(":");
    if (hextets.length !== 8) {
      throw new Error(ERRORS.INVALID_IPV6);
    }
    for (let i = 0; i < 8; i++) {
      const value = parseHextet(hextets[i]!);
      buffer.writeUInt16BE(value, i * 2);
    }
    return buffer;
  }

  const beforeDouble = normalized.slice(0, doubleColonIndex);
  const afterDouble = normalized.slice(doubleColonIndex + 2);
  const leftHextets = beforeDouble ? beforeDouble.split(":") : [];
  const rightHextets = afterDouble ? afterDouble.split(":") : [];

  if (leftHextets.length + rightHextets.length >= 8) {
    throw new Error(ERRORS.INVALID_IPV6);
  }

  for (let i = 0; i < leftHextets.length; i++) {
    const value = parseHextet(leftHextets[i]!);
    buffer.writeUInt16BE(value, i * 2);
  }

  const rightStartIndex = 8 - rightHextets.length;
  for (let i = 0; i < rightHextets.length; i++) {
    const value = parseHextet(rightHextets[i]!);
    buffer.writeUInt16BE(value, (rightStartIndex + i) * 2);
  }

  return buffer;
}

export function parseIPv4(input: string): Buffer {
  const normalized = normalizeIpAddress(input, "ipv4");
  return parseIPv4Impl(normalized);
}

export function parseIPv6(input: string): Buffer {
  const normalized = normalizeIpAddress(input, "ipv6");
  return parseIPv6Impl(normalized);
}

export function parseIpEndpoint(
  input: string,
  defaultPort: number = 0
): ParsedIpEndpoint {
  if (defaultPort < 0 || defaultPort > 65535) {
    throw new RangeError("Default port out of range");
  }

  const parsed = SocketAddress.parse(input);
  if (parsed != null) {
    let port = parsed.port;
    if (port === 0) {
      port = defaultPort;
    }
    const bytes =
      parsed.family === "ipv4"
        ? parseIPv4(parsed.address)
        : parseIPv6(parsed.address);

    return {
      family: parsed.family,
      address: parsed.address,
      port,
      bytes,
    };
  }

  // Bare addresses (no port) are parsed via explicit family constructors.
  if (isIPv4(input)) {
    const normalized = normalizeIpAddress(input, "ipv4");
    return {
      family: "ipv4",
      address: normalized,
      port: defaultPort,
      bytes: parseIPv4Impl(normalized),
    };
  } else if (isIPv6(input)) {
    const normalized = normalizeIpAddress(input, "ipv6");
    return {
      family: "ipv6",
      address: normalized,
      port: defaultPort,
      bytes: parseIPv6Impl(normalized),
    };
  }

  throw new Error(ERRORS.INVALID_IP_ENDPOINT);
}

function normalizeIpAddress(input: string, family: IPVersion): string {
  if (family !== "ipv4" && family !== "ipv6") {
    throw new TypeError('Invalid family argument. Must be "ipv4" or "ipv6".');
  }

  try {
    const normalized = new SocketAddress({ address: input, family });
    return normalized.address.toLowerCase();
  } catch {
    throw new Error(
      family === "ipv4" ? ERRORS.INVALID_IPV4 : ERRORS.INVALID_IPV6
    );
  }
}

function parseHextet(hextet: string): number {
  if (hextet.length === 0 || hextet.length > 4) {
    throw new SyntaxError("Invalid hextet");
  }

  const value = Number.parseInt(hextet, 16);
  if (Number.isNaN(value)) {
    throw new SyntaxError("Failed to parse hextet as a number");
  }

  if (value < 0 || value > 0xffff) {
    throw new RangeError("Hextet value out of range");
  }

  return value;
}
