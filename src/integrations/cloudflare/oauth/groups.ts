export type CloudflarePermissionGroupId =
  | 'account_identity'
  | 'dns_domains'
  | 'workers_compute'
  | 'network_connectivity'
  | 'security_zero_trust'
  | 'analytics_observability'
  | 'storage_data'
  | 'media_communications'
  | 'developer_platform_ai'
  | 'advanced_specialized';

export interface CloudflarePermissionGroupDefinition {
  id: CloudflarePermissionGroupId;
  name: string;
  description: string;
  order: number;
}

export const CLOUDFLARE_PERMISSION_GROUPS: readonly CloudflarePermissionGroupDefinition[] = [
  {
    id: 'account_identity',
    name: 'Account & Identity',
    description:
      'Manage Cloudflare account settings, memberships, user details, API tokens, notifications, shared resources, tags, billing payments, and domain registrar ownership.',
    order: 1,
  },
  {
    id: 'dns_domains',
    name: 'DNS & Domains',
    description:
      'Control zones, authoritative DNS records, DNS Firewall, DNS Views, page rules, URL redirects, transform rules, zone versioning, Web3 hostnames, and URL scanning.',
    order: 2,
  },
  {
    id: 'workers_compute',
    name: 'Workers & Compute',
    description:
      'Deploy and manage Workers scripts, bindings, routes, Workers Builds CI, Pages metadata, Snippets, Containers, Cloudchamber, Browser Rendering, Hyperdrive, and Flagship.',
    order: 3,
  },
  {
    id: 'network_connectivity',
    name: 'Network & Connectivity',
    description:
      'Configure Cloudflare Tunnels, Load Balancing, health checks, Magic Transit, Magic WAN, IP prefixes, BGP, cache purging and settings, Waiting Rooms, and origin routing.',
    order: 4,
  },
  {
    id: 'security_zero_trust',
    name: 'Security & Zero Trust',
    description:
      'Administer WAF, custom rulesets, DDoS protection, SSL/TLS certificates, Zero Trust Access, WARP & Cloudflared connectors, CASB, Turnstile, Bots, Page Shield, Fraud, and Threat Intel.',
    order: 5,
  },
  {
    id: 'analytics_observability',
    name: 'Analytics & Observability',
    description:
      'Inspect account and zone analytics, Logpush/logs, Workers Observability & Telemetry, Live Tail streams, Request Tracer, PCAPs, Data Localization Suite, and Radar.',
    order: 6,
  },
  {
    id: 'storage_data',
    name: 'Storage & Data',
    description:
      'Manage D1 databases, Workers KV, R2 buckets and objects, R2 Data Catalog, Queues, Secrets Store, Artifacts, Pipelines, Pub/Sub, Vectorize, Agent Memory, and Field Extractor.',
    order: 7,
  },
  {
    id: 'media_communications',
    name: 'Media & Communications',
    description:
      'Operate Cloudflare Stream, Images, Calls, Realtime, Media over QUIC (MoQ), Email Routing & Sending, Messaging, and Zaraz tag management.',
    order: 8,
  },
  {
    id: 'developer_platform_ai',
    name: 'Developer Platform & AI',
    description:
      'Control Workers AI, AI Gateway, AI Search, RAG pipelines, AI Audit, Cloudflare Agents, Constellation, MCP Portals, Web Search, and AI Gateway evaluations.',
    order: 9,
  },
  {
    id: 'advanced_specialized',
    name: 'Advanced & Specialized Services',
    description:
      'Manage Fleet & Feedback/Billing management (FBM), IoT provisioning, partner integrations, Precursor, Configuration Selector, and sandbox registrar domains.',
    order: 10,
  },
] as const;

export const CLOUDFLARE_PERMISSION_GROUP_MAP = new Map<
  CloudflarePermissionGroupId,
  CloudflarePermissionGroupDefinition
>(CLOUDFLARE_PERMISSION_GROUPS.map((g) => [g.id, g]));

export function getCloudflarePermissionGroup(
  id: CloudflarePermissionGroupId
): CloudflarePermissionGroupDefinition {
  const grp = CLOUDFLARE_PERMISSION_GROUP_MAP.get(id);
  if (!grp) {
    throw new Error(`Unknown Cloudflare permission group: ${id}`);
  }
  return grp;
}
