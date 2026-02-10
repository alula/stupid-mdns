export {
  DNS_CLASS_CACHE_FLUSH,
  DNS_CLASS_IN,
  DNS_TYPE_A,
  DNS_TYPE_AAAA,
} from "./dns.ts";
export { encodeIPv4, encodeIPv6 } from "./dns.ts";
export { createMdnsServer } from "./mdns.ts";
export type {
  AnnouncementCallback,
  MdnsRecordBuilderContext,
  MdnsResourceRecord,
  MdnsServer,
  MdnsServerOptions,
} from "./mdns.ts";
