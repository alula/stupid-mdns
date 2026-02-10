import { networkInterfaces } from "node:os";
import process from "node:process";
import {
  createMdnsServer,
  DNS_CLASS_CACHE_FLUSH,
  DNS_CLASS_IN,
  DNS_TYPE_A,
  DNS_TYPE_AAAA,
  encodeIPv4,
  encodeIPv6,
} from "./index.ts";

function selectDefaultIps(): { ipv4?: string; ipv6?: string } {
  const interfaces = networkInterfaces();
  let ipv4: string | null = null;
  let ipv6: string | null = null;

  for (const entries of Object.values(interfaces)) {
    if (entries == null) {
      continue;
    }
    for (const entry of entries) {
      if (entry.internal) {
        continue;
      }
      if (entry.family === "IPv4" && ipv4 == null) {
        ipv4 = entry.address;
      }
      if (entry.family === "IPv6" && ipv6 == null) {
        ipv6 = entry.address;
      }
      if (ipv4 != null && ipv6 != null) {
        return {
          ...(ipv4 != null ? { ipv4 } : {}),
          ...(ipv6 != null ? { ipv6 } : {}),
        };
      }
    }
  }

  return {
    ...(ipv4 != null ? { ipv4 } : {}),
    ...(ipv6 != null ? { ipv6 } : {}),
  };
}

async function main(): Promise<void> {
  const hostname = process.env.MDNS_HOSTNAME ?? "stupid-mdns";
  const envIpv4 = process.env.MDNS_IP4;
  const envIpv6 = process.env.MDNS_IP6;
  const fallback = selectDefaultIps();

  const ipv4 = envIpv4 ?? fallback.ipv4;
  const ipv6 = envIpv6 ?? fallback.ipv6;
  if (ipv4 == null && ipv6 == null) {
    throw new Error(
      "No usable IPv4 or IPv6 address found. Set MDNS_IP4 and/or MDNS_IP6."
    );
  }

  const server = createMdnsServer({
    hostname,
    debugLog: (message) => {
      console.debug(`[DEBUG] ${message}`);
    },
  });

  server.setAnnouncementCallback((ctx) => {
    if (ipv4 != null) {
      ctx.pushAnswerRecord({
        type: DNS_TYPE_A,
        classValue: DNS_CLASS_IN | DNS_CLASS_CACHE_FLUSH,
        ttlSeconds: ctx.ttlSeconds,
        rdata: encodeIPv4(ipv4),
      });
    }
    if (ipv6 != null) {
      ctx.pushAnswerRecord({
        type: DNS_TYPE_AAAA,
        classValue: DNS_CLASS_IN | DNS_CLASS_CACHE_FLUSH,
        ttlSeconds: ctx.ttlSeconds,
        rdata: encodeIPv6(ipv6),
      });
    }
  });

  await server.start();
  process.stdout.write(
    `mDNS local test server running for ${hostname} (${ipv4 ?? "no-ipv4"}, ${
      ipv6 ?? "no-ipv6"
    })\n`
  );

  const shutdown = async (signal: NodeJS.Signals): Promise<void> => {
    process.stdout.write(`Received ${signal}, stopping server...\n`);
    await server.stop();
    process.exit(0);
  };

  process.on("SIGINT", () => {
    void shutdown("SIGINT");
  });
  process.on("SIGTERM", () => {
    void shutdown("SIGTERM");
  });
}

void main().catch((error) => {
  process.stderr.write(
    `Failed to start mDNS local test server: ${String(error)}\n`
  );
  process.exit(1);
});
