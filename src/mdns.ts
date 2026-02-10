import { createSocket, type RemoteInfo, type Socket } from "node:dgram";
import {
  DNS_CLASS_ANY,
  DNS_CLASS_IN,
  DNS_HEADER_LENGTH,
  decodeHeader,
  decodeQuestion,
  encodeHeader,
  encodeQuestion,
  encodeResourceRecord,
  normalizeHostname,
  type DnsQuestion,
} from "./dns.ts";

const MDNS_PORT = 5353;
const MDNS_MULTICAST_IPV4 = "224.0.0.251";
const MDNS_MULTICAST_IPV6 = "ff02::fb";
const MDNS_RESPONSE_FLAGS = 0x8400;
const MDNS_DEFAULT_TTL_SECONDS = 120;
const LEGACY_UNICAST_MAX_TTL_SECONDS = 10;

/** Single resource record pushed by the user in the announcement callback. */
export interface MdnsResourceRecord {
  type: number;
  classValue: number;
  ttlSeconds: number;
  rdata: Buffer;
}

/** Context passed to the announcement callback; use it to push answer and additional records. */
export interface MdnsRecordBuilderContext {
  /** Normalized hostname (e.g. "host.local.") used for this server. */
  hostname: string;
  /** Suggested TTL for this response (announcement, goodbye, or query reply). */
  ttlSeconds: number;
  /** Suggested cache-flush bit (true for multicast/announcement, false for legacy unicast). */
  cacheFlush: boolean;
  pushAnswerRecord(record: MdnsResourceRecord): void;
  pushAdditionalRecord(record: MdnsResourceRecord): void;
}

export type AnnouncementCallback = (ctx: MdnsRecordBuilderContext) => void;

export interface MdnsServerOptions {
  hostname: string;
  interface4?: string;
  interface6?: string;
  /** Default TTL for responses when using the callback (e.g. 120). */
  ttlSeconds?: number;
  debugLog?: (message: string) => void;
}

export interface MdnsServer {
  /** Set the callback that provides answer/additional records for announcements and query replies. */
  setAnnouncementCallback(callback: AnnouncementCallback): void;
  start(): Promise<void>;
  stop(): Promise<void>;
}

interface ResourceRecord {
  type: number;
  classValue: number;
  ttlSeconds: number;
  rdata: Buffer;
}

interface ResponseData {
  answerRecords: ResourceRecord[];
  additionalRecords: ResourceRecord[];
}

type AddressFamily = "udp4" | "udp6";

interface SocketEntry {
  family: AddressFamily;
  socket: Socket;
  bindAddress: string;
  multicastAddress: string;
  networkInterface: string | undefined;
}

function recordKey(record: ResourceRecord): string {
  return `${record.type}-${record.rdata.toString("hex")}-${record.classValue}-${
    record.ttlSeconds
  }`;
}

function createRecordBuilderContext(
  hostname: string,
  ttlSeconds: number,
  cacheFlush: boolean
): { ctx: MdnsRecordBuilderContext; data: ResponseData } {
  const answerRecords: ResourceRecord[] = [];
  const additionalRecords: ResourceRecord[] = [];
  const answerKeys = new Set<string>();
  const additionalKeys = new Set<string>();

  const pushUnique = (
    list: ResourceRecord[],
    keys: Set<string>,
    record: MdnsResourceRecord
  ): void => {
    const key = recordKey(record);
    if (keys.has(key)) return;
    keys.add(key);
    list.push(record);
  };

  const ctx: MdnsRecordBuilderContext = {
    hostname,
    ttlSeconds,
    cacheFlush,
    pushAnswerRecord(record) {
      pushUnique(answerRecords, answerKeys, record);
    },
    pushAdditionalRecord(record) {
      pushUnique(additionalRecords, additionalKeys, record);
    },
  };

  return { ctx, data: { answerRecords, additionalRecords } };
}

class MdnsServerImpl implements MdnsServer {
  readonly #normalizedHostname: string;
  readonly #ttlSeconds: number;
  readonly #sockets: SocketEntry[];
  #started = false;
  #closed = false;
  #announceTimer: NodeJS.Timeout | undefined;
  #announcementCallback: AnnouncementCallback | undefined;
  #debugLog: ((message: string) => void) | undefined;

  constructor(options: MdnsServerOptions) {
    this.#normalizedHostname = normalizeHostname(options.hostname);
    this.#ttlSeconds = options.ttlSeconds ?? MDNS_DEFAULT_TTL_SECONDS;
    this.#sockets = [
      {
        family: "udp4",
        socket: createSocket({ type: "udp4", reuseAddr: true }),
        bindAddress: "0.0.0.0",
        multicastAddress: MDNS_MULTICAST_IPV4,
        networkInterface: options.interface4,
      },
      {
        family: "udp6",
        socket: createSocket({ type: "udp6", reuseAddr: true }),
        bindAddress: "::",
        multicastAddress: MDNS_MULTICAST_IPV6,
        networkInterface: options.interface6,
      },
    ];
    this.#debugLog = options.debugLog;

    for (const entry of this.#sockets) {
      entry.socket.on("message", (packet, rinfo) => {
        void this.handleIncomingMessage(entry, packet, rinfo);
      });
    }
  }

  setAnnouncementCallback(callback: AnnouncementCallback): void {
    this.#announcementCallback = callback;
  }

  async start(): Promise<void> {
    if (this.#started) {
      return;
    }
    if (this.#closed) {
      throw new Error("Server is closed");
    }

    await Promise.all(
      this.#sockets.map((entry) =>
        bindSocket(entry.socket, entry.bindAddress, MDNS_PORT)
      )
    );
    this.configureSockets();

    this.#started = true;
    this.#debugLog?.("mDNS server starting...");

    await this.sendAnnouncements(this.#ttlSeconds);
    this.#announceTimer = setTimeout(() => {
      void this.sendAnnouncements(this.#ttlSeconds);
    }, 1000);
  }

  async stop(): Promise<void> {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    this.#started = false;

    this.#debugLog?.("mDNS server stopping...");

    if (this.#announceTimer != null) {
      clearTimeout(this.#announceTimer);
      this.#announceTimer = undefined;
    }

    // Best effort "goodbye" announcement with TTL=0 before closing sockets.
    await this.sendAnnouncements(0).catch(() => void 0);
    await Promise.allSettled(
      this.#sockets.map((entry) => closeSocket(entry.socket))
    );
  }

  private configureSockets(): void {
    for (const entry of this.#sockets) {
      joinMulticast(
        entry.socket,
        entry.multicastAddress,
        entry.networkInterface
      );
      entry.socket.setMulticastTTL(255);
      entry.socket.setMulticastLoopback(true);
    }
  }

  private async sendAnnouncements(recordTtlSeconds: number): Promise<void> {
    const responseData = this.buildRecords(recordTtlSeconds, true);
    if (this.#debugLog) {
      this.#debugLog(
        `Sending multicast announcements with TTL=${recordTtlSeconds}`
      );

      const printRecords = (records: ResourceRecord[]) => {
        for (const record of records) {
          const rdataHex = record.rdata.toString("hex");
          this.#debugLog!(`  - TYPE=${record.type} RDATA=${rdataHex}`);
        }
      };

      this.#debugLog("** Answer records:");
      printRecords(responseData.answerRecords);
      this.#debugLog("** Additional records:");
      printRecords(responseData.additionalRecords);
      this.#debugLog("* End of announcements");
    }

    await Promise.all(
      this.#sockets.map((entry) =>
        this.sendMulticastResponse(entry, responseData)
      )
    );
  }

  private buildRecords(
    recordTtlSeconds: number,
    cacheFlush: boolean
  ): ResponseData {
    const { ctx, data } = createRecordBuilderContext(
      this.#normalizedHostname,
      recordTtlSeconds,
      cacheFlush
    );
    this.#announcementCallback?.(ctx);
    return data;
  }

  private async handleIncomingMessage(
    entry: SocketEntry,
    packet: Buffer,
    rinfo: RemoteInfo
  ): Promise<void> {
    if (!this.#started || packet.length < DNS_HEADER_LENGTH) {
      return;
    }

    let header;
    try {
      header = decodeHeader(packet);
    } catch {
      return;
    }

    // Ignore non-query packets.
    if ((header.flags & 0x8000) !== 0) {
      return;
    }

    let offset = DNS_HEADER_LENGTH;
    const questions: DnsQuestion[] = [];
    for (let i = 0; i < header.qdcount; i++) {
      let question: DnsQuestion;
      try {
        question = decodeQuestion(packet, offset);
      } catch {
        return;
      }
      questions.push(question);
      offset = question.offset;
    }

    const isMulticastQuery = rinfo.port === MDNS_PORT;
    const responseData = this.buildQueryResponse(questions, isMulticastQuery);
    if (responseData == null) {
      return;
    }

    if (!isMulticastQuery) {
      const response = this.buildLegacyUnicastResponse(
        header.id,
        questions,
        responseData
      );
      await sendPacket(entry.socket, response, rinfo.port, rinfo.address);
      return;
    }

    await this.sendMulticastResponse(entry, responseData);
  }

  private buildQueryResponse(
    questions: DnsQuestion[],
    isMulticast: boolean
  ): ResponseData | null {
    const hasMatchingQuestion = questions.some(
      (q) =>
        q.name === this.#normalizedHostname &&
        (q.qclass === DNS_CLASS_IN || q.qclass === DNS_CLASS_ANY)
    );
    if (!hasMatchingQuestion) {
      return null;
    }

    const recordTtl = isMulticast
      ? this.#ttlSeconds
      : Math.min(this.#ttlSeconds, LEGACY_UNICAST_MAX_TTL_SECONDS);
    const responseData = this.buildRecords(recordTtl, isMulticast);
    if (responseData.answerRecords.length === 0) {
      return null;
    }
    return responseData;
  }

  private async sendMulticastResponse(
    entry: SocketEntry,
    responseData: ResponseData
  ): Promise<void> {
    if (
      responseData.answerRecords.length === 0 &&
      responseData.additionalRecords.length === 0
    ) {
      return;
    }

    const response = this.buildResponsePacket(
      0,
      0,
      responseData.answerRecords,
      responseData.additionalRecords,
      []
    );
    await sendPacket(entry.socket, response, MDNS_PORT, entry.multicastAddress);
  }

  private buildLegacyUnicastResponse(
    id: number,
    questions: DnsQuestion[],
    responseData: ResponseData
  ): Buffer {
    const questionBuffers = questions.map((question) =>
      encodeQuestion(question.name, question.qtype, question.qclassRaw)
    );
    return this.buildResponsePacket(
      id,
      questionBuffers.length,
      responseData.answerRecords,
      responseData.additionalRecords,
      questionBuffers
    );
  }

  private buildResponsePacket(
    id: number,
    qdcount: number,
    answerRecords: ResourceRecord[],
    additionalRecords: ResourceRecord[],
    questionBuffers: Buffer[]
  ): Buffer {
    const answerBuffers = encodeRecordSet(
      this.#normalizedHostname,
      answerRecords
    );
    const additionalBuffers = encodeRecordSet(
      this.#normalizedHostname,
      additionalRecords
    );

    const header = encodeHeader(
      id,
      MDNS_RESPONSE_FLAGS,
      qdcount,
      answerBuffers.length,
      0,
      additionalBuffers.length
    );
    return Buffer.concat([
      header,
      ...questionBuffers,
      ...answerBuffers,
      ...additionalBuffers,
    ]);
  }
}

export function createMdnsServer(options: MdnsServerOptions): MdnsServer {
  return new MdnsServerImpl(options);
}

function joinMulticast(
  socket: Socket,
  multicastAddress: string,
  networkInterface?: string
): void {
  try {
    if (networkInterface != null && networkInterface.length > 0) {
      socket.addMembership(multicastAddress, networkInterface);
    } else {
      socket.addMembership(multicastAddress);
    }
  } catch (error) {
    throw new Error(
      `Failed to join multicast group ${multicastAddress}: ${String(error)}`
    );
  }
}

function bindSocket(
  socket: Socket,
  address: string,
  port: number
): Promise<void> {
  return new Promise((resolve, reject) => {
    const onError = (error: Error): void => {
      socket.off("listening", onListening);
      reject(error);
    };
    const onListening = (): void => {
      socket.off("error", onError);
      resolve();
    };
    socket.once("error", onError);
    socket.once("listening", onListening);
    socket.bind(port, address);
  });
}

function closeSocket(socket: Socket): Promise<void> {
  return new Promise((resolve) => {
    socket.close(() => resolve());
  });
}

function sendPacket(
  socket: Socket,
  packet: Buffer,
  port: number,
  address: string
): Promise<void> {
  return new Promise((resolve, reject) => {
    socket.send(packet, port, address, (error) => {
      if (error != null) {
        reject(error);
        return;
      }
      resolve();
    });
  });
}

function encodeRecordSet(
  hostname: string,
  records: ResourceRecord[]
): Buffer[] {
  return records.map((record) =>
    encodeResourceRecord(
      hostname,
      record.type,
      record.classValue,
      record.ttlSeconds,
      record.rdata
    )
  );
}
