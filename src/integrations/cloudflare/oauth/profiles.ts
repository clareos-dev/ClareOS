import type { CloudflarePermissionGroupId } from './groups';
import { CLOUDFLARE_CANONICAL_SCOPES } from './registry';

export type CloudflarePermissionProfileId =
  | 'basic_account_management'
  | 'dns_manager'
  | 'developer_platform'
  | 'security_manager'
  | 'network_manager'
  | 'analytics_manager'
  | 'full_cloudflare_management';

export interface CloudflareBuiltInProfileDefinition {
  id: CloudflarePermissionProfileId;
  name: string;
  description: string;
  isFullAccess: boolean;
  recommendedFor: string;
  groupIds: readonly CloudflarePermissionGroupId[];
  scopes: readonly string[];
}

export type CloudflareOAuthFeatureId =
  | 'account_identity'
  | 'zones_read'
  | 'dns_edit'
  | 'workers_read'
  | 'workers_write'
  | 'analytics_read';

export interface CloudflareOAuthFeatureDefinition {
  id: CloudflareOAuthFeatureId;
  label: string;
  description: string;
  required: boolean;
  defaultSelected: boolean;
  scopes: readonly string[];
  legacyAcceptedScopes?: readonly string[];
  highRisk: boolean;
}

export const DEFAULT_CLOUDFLARE_PERMISSION_PROFILE_ID: CloudflarePermissionProfileId =
  'basic_account_management';

const BASIC_ACCOUNT_MANAGEMENT_SCOPES = [
  'account-settings.read',
  'account-settings.write',
  'memberships.read',
  'notifications.read',
  'resource-library.read',
  'resource-sharing.read',
  'tag.read',
  'user-details.read',
] as const;

const DNS_MANAGER_SCOPES = [
  'account-dns-settings.read',
  'account-dns-settings.write',
  'dns-firewall.read',
  'dns-firewall.write',
  'dns-view.read',
  'dns-view.write',
  'dns.read',
  'dns.write',
  'dynamic-redirect.read',
  'dynamic-redirect.write',
  'mass-url-redirects.read',
  'mass-url-redirects.write',
  'page-rules.read',
  'page-rules.write',
  'registrar-domains.read',
  'transform-rules.read',
  'transform-rules.write',
  'url-scanner.read',
  'web3-hostnames.read',
  'web3-hostnames.write',
  'zone-dns-settings.read',
  'zone-dns-settings.write',
  'zone-settings.read',
  'zone-settings.write',
  'zone-transform-rules.read',
  'zone-transform-rules.write',
  'zone-versioning.read',
  'zone-versioning.write',
  'zone.read',
  'zone.write',
] as const;

const DEVELOPER_PLATFORM_SCOPES = [
  'account-settings.read',
  'memberships.read',
  'user-details.read',
  'workers-scripts.metadata_read',
  'workers-scripts.content_read',
  'workers-scripts.edit',
  'workers-routes.write',
  'workers-ci.read',
  'workers-ci.write',
  'snippets.read',
  'snippets.write',
  'containers.read',
  'containers.write',
  'cloudchamber.read',
  'cloudchamber.write',
  'browser-rendering.read',
  'browser-rendering.write',
  'flagship.read',
  'flagship.write',
  'd1.read',
  'd1.write',
  'workers-kv-storage.read',
  'workers-kv-storage.write',
  'workers-r2.read',
  'workers-r2.write',
  'workers-r2-bucket-item.read',
  'workers-r2-bucket-item.write',
  'r2-catalog.read',
  'r2-catalog.write',
  'artifacts.read',
  'artifacts.write',
  'queues.read',
  'queues.write',
  'pipelines.write',
  'pipelines.send',
  'vectorize.read',
  'vectorize.write',
  'secrets-store.read',
  'secrets-store.write',
  'hyperdrive-planetscale.setup',
  'ai.read',
  'ai.write',
  'ai-model.read',
  'ai-model.write',
  'aig.read',
  'aig.write',
  'aig.run',
  'agw.read',
  'agw.write',
  'agw.run',
  'cf-agents.read',
  'cf-agents.write',
  'observability.read',
  'observability.write',
  'workers-observability.read',
  'workers-observability.write',
  'workers-observability-telemetry.write',
  'workers-tail.read',
] as const;

const SECURITY_MANAGER_SCOPES = [
  'access.read',
  'access.write',
  'access-app.read',
  'access-app.write',
  'access-policy.read',
  'access-policy.write',
  'access-group.read',
  'access-group.write',
  'access-idp.read',
  'access-idp.write',
  'access-org.read',
  'access-service-token.read',
  'access-service-token.write',
  'account-api-gateway.read',
  'account-api-gateway.write',
  'account-firewall-access-rules.read',
  'account-firewall-access-rules.write',
  'account-rule-lists.read',
  'account-rule-lists.write',
  'account-rulesets.read',
  'account-rulesets.write',
  'account-security-center-insights.read',
  'account-ssl-and-certificates.read',
  'account-ssl-and-certificates.write',
  'account-waf.read',
  'account-waf.write',
  'api-gateway.read',
  'api-gateway.write',
  'bot-management.read',
  'bot-management.write',
  'challenge-widgets.read',
  'challenge-widgets.write',
  'ddos-protection.read',
  'ddos-protection.write',
  'firewall-for-ai.read',
  'firewall-for-ai.write',
  'firewall-services.read',
  'firewall-services.write',
  'page-shield.read',
  'page.shield',
  'ssl-and-certificates.read',
  'ssl-and-certificates.write',
  'teams.read',
  'teams.write',
  'teams-networks.read',
  'teams-networks.write',
  'zone-security-center-insights.read',
  'zone-waf.read',
  'zone-waf.write',
  'zone.read',
] as const;

const NETWORK_MANAGER_SCOPES = [
  'account-custom-asset.read',
  'account-custom-asset.write',
  'account-custom-error-rules.read',
  'account-custom-error-rules.write',
  'account-custom-pages.read',
  'account-custom-pages.write',
  'account-waiting-rooms.read',
  'address-maps.read',
  'address-maps.write',
  'argotunnel.read',
  'argotunnel.write',
  'cache-settings.read',
  'cache-settings.write',
  'cache.purge',
  'cloud-connector.read',
  'cloud-connector.write',
  'connectivity-directory.read',
  'connectivity-directory.bind',
  'custom-errors.read',
  'custom-errors.write',
  'custom-pages.read',
  'custom-pages.write',
  'healthcheck.read',
  'healthcheck.write',
  'ip-prefix.read',
  'ip-prefix.write',
  'load-balancers.read',
  'load-balancers.write',
  'load-balancers-account.read',
  'load-balancers-account.write',
  'load-balancing-monitors-and-pools.read',
  'load-balancing-monitors-and-pools.write',
  'magic-transit.read',
  'magic-transit.write',
  'magic-wan.read',
  'magic-wan.write',
  'managed-headers.read',
  'managed-headers.write',
  'origin.read',
  'origin.write',
  'query-cache.read',
  'query-cache.write',
  'response-compression.read',
  'response-compression.write',
  'waiting-rooms.read',
  'waiting-rooms.write',
  'zone.read',
] as const;

const ANALYTICS_MANAGER_SCOPES = [
  'account-analytics.read',
  'account-logs.read',
  'account-logs.write',
  'account-security-center-insights.read',
  'account-settings.read',
  'analytics.read',
  'dls.read',
  'logs.read',
  'logs.write',
  'pcaps-api.read',
  'radar.read',
  'reports-application-security-report.read',
  'request-tracer.read',
  'workers-observability.read',
  'workers-observability-telemetry.write',
  'workers-tail.read',
  'zone-observability.read',
  'zone-observability.write',
  'zone-security-center-insights.read',
  'zone.read',
] as const;

const FULL_CLOUDFLARE_MANAGEMENT_SCOPES: readonly string[] = CLOUDFLARE_CANONICAL_SCOPES.map(
  (entry) => entry.scope
);

export const CLOUDFLARE_BUILT_IN_PROFILES: readonly CloudflareBuiltInProfileDefinition[] = [
  {
    id: 'basic_account_management',
    name: 'Basic Account Management',
    description:
      'Minimal least-privilege account discovery, memberships, notifications, resource library, tags, and user identity.',
    isFullAccess: false,
    recommendedFor: 'Initial account connection and read-focused governance',
    groupIds: ['account_identity'],
    scopes: BASIC_ACCOUNT_MANAGEMENT_SCOPES,
  },
  {
    id: 'dns_manager',
    name: 'DNS Manager',
    description:
      'Full DNS zone, record, DNSSEC/DNS firewall, page rules, redirects, transform rules, and domain configuration.',
    isFullAccess: false,
    recommendedFor: 'Domain routing, DNS management, and redirect operators',
    groupIds: ['dns_domains', 'account_identity'],
    scopes: DNS_MANAGER_SCOPES,
  },
  {
    id: 'developer_platform',
    name: 'Developer Platform',
    description:
      'Complete Cloudflare Developer Platform: Workers Scripts, Snippets, Containers, D1, KV, R2, R2 Catalog, Queues, Pipelines, Vectorize, Secrets Store, Workers AI & Models, AI Gateway, Observability, and Live Tail.',
    isFullAccess: false,
    recommendedFor: 'App builders, CI/CD pipelines, edge compute, and AI workloads',
    groupIds: [
      'account_identity',
      'workers_compute',
      'storage_data',
      'developer_platform_ai',
      'analytics_observability',
    ],
    scopes: DEVELOPER_PLATFORM_SCOPES,
  },
  {
    id: 'security_manager',
    name: 'Security Manager',
    description:
      'WAF, Rulesets, Access Zero Trust, SSL/TLS certificates, API Gateway, Bot Management, DDoS protection, Challenge Widgets, and Page Shield.',
    isFullAccess: false,
    recommendedFor: 'Security operations, Zero Trust administrators, and edge hardening',
    groupIds: ['security_zero_trust', 'dns_domains'],
    scopes: SECURITY_MANAGER_SCOPES,
  },
  {
    id: 'network_manager',
    name: 'Network Manager',
    description:
      'Load Balancers, Cloudflare Tunnels, Healthchecks, Caching & Purge, Waiting Rooms, Magic Transit/WAN, IP Prefixes, and Origin controls.',
    isFullAccess: false,
    recommendedFor: 'Network reliability, traffic engineering, and edge caching',
    groupIds: ['network_connectivity', 'dns_domains'],
    scopes: NETWORK_MANAGER_SCOPES,
  },
  {
    id: 'analytics_manager',
    name: 'Analytics Manager',
    description:
      'Account and zone analytics, Logpush/Instant Logs, Workers Observability, Live Tail, Radar, Request Tracer, and security reports.',
    isFullAccess: false,
    recommendedFor: 'Observability, SRE monitoring, and telemetry pipelines',
    groupIds: ['analytics_observability', 'security_zero_trust', 'account_identity', 'dns_domains'],
    scopes: ANALYTICS_MANAGER_SCOPES,
  },
  {
    id: 'full_cloudflare_management',
    name: 'Full Cloudflare Management',
    description:
      'All 384 canonical Cloudflare OAuth permission scopes across all 10 functional product groups.',
    isFullAccess: true,
    recommendedFor: 'Complete administrative control across every Cloudflare product surface',
    groupIds: [
      'account_identity',
      'dns_domains',
      'workers_compute',
      'network_connectivity',
      'security_zero_trust',
      'analytics_observability',
      'storage_data',
      'media_communications',
      'developer_platform_ai',
      'advanced_specialized',
    ],
    scopes: FULL_CLOUDFLARE_MANAGEMENT_SCOPES,
  },
] as const;

export const CLOUDFLARE_BUILT_IN_PROFILE_MAP = new Map<
  CloudflarePermissionProfileId,
  CloudflareBuiltInProfileDefinition
>(CLOUDFLARE_BUILT_IN_PROFILES.map((profile) => [profile.id, profile]));

export function isBuiltInPermissionProfileId(id: string): id is CloudflarePermissionProfileId {
  return CLOUDFLARE_BUILT_IN_PROFILE_MAP.has(id as CloudflarePermissionProfileId);
}

/**
 * Legacy feature toggles mapped strictly onto verified canonical dot-format Cloudflare OAuth scopes.
 * Does NOT inject unsupported OIDC/offline scopes (openid, profile, email, offline_access).
 */
export const CLOUDFLARE_OAUTH_FEATURES: readonly CloudflareOAuthFeatureDefinition[] = [
  {
    id: 'account_identity',
    label: 'Account Discovery & Identity',
    description: 'Read authorized Cloudflare account settings, memberships, and user details.',
    required: true,
    defaultSelected: true,
    scopes: ['account-settings.read', 'memberships.read', 'user-details.read'],
    legacyAcceptedScopes: ['account:read'],
    highRisk: false,
  },
  {
    id: 'zones_read',
    label: 'Zones & Domains Read',
    description: 'Inspect domains and DNS zones inside authorized Cloudflare accounts.',
    required: false,
    defaultSelected: false,
    scopes: ['zone.read'],
    legacyAcceptedScopes: ['zone:read'],
    highRisk: false,
  },
  {
    id: 'dns_edit',
    label: 'DNS Records Management',
    description: 'Create and update DNS records for Worker proxy custom hostnames.',
    required: false,
    defaultSelected: false,
    scopes: ['zone.read', 'dns.read', 'dns.write'],
    legacyAcceptedScopes: ['dns_records:edit'],
    highRisk: true,
  },
  {
    id: 'workers_read',
    label: 'Workers Inventory & Read',
    description: 'List deployed Workers scripts, metadata, and source bundle content.',
    required: false,
    defaultSelected: true,
    scopes: ['workers-scripts.metadata_read', 'workers-scripts.content_read'],
    legacyAcceptedScopes: ['workers-platform.read'],
    highRisk: false,
  },
  {
    id: 'workers_write',
    label: 'Workers Deployment & Management',
    description: 'Deploy Worker scripts, routes, versions, and environment bindings.',
    required: false,
    defaultSelected: false,
    scopes: ['workers-scripts.metadata_read', 'workers-scripts.content_read', 'workers-scripts.edit'],
    legacyAcceptedScopes: ['workers-platform.write'],
    highRisk: true,
  },
  {
    id: 'analytics_read',
    label: 'Analytics & Telemetry Read',
    description: 'Read account and Worker analytics metrics for observability dashboards.',
    required: false,
    defaultSelected: false,
    scopes: ['analytics.read', 'account-analytics.read'],
    legacyAcceptedScopes: ['analytics:read'],
    highRisk: false,
  },
] as const;
