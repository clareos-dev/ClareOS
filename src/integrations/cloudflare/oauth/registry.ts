import type { CloudflarePermissionGroupId } from './groups';

export type CloudflareScopeAccessType =
  | 'read'
  | 'write'
  | 'edit'
  | 'admin'
  | 'revoke'
  | 'run'
  | 'content_read'
  | 'metadata_read'
  | 'purge'
  | 'bind'
  | 'index'
  | 'monitoring'
  | 'report'
  | 'setup'
  | 'send'
  | 'shield'
  | 'location';

export type CloudflareScopeAccessCategory = 'read' | 'write' | 'admin';

export const CLOUDFLARE_ACCESS_CATEGORY_ORDER: Record<CloudflareScopeAccessCategory, number> = {
  read: 0,
  write: 1,
  admin: 2,
};

export interface CloudflareCanonicalScopeDefinition {
  scope: string;
  groupId: CloudflarePermissionGroupId;
  group: string;
  service: string;
  secondaryServices?: readonly string[];
  description: string;
  accessType: CloudflareScopeAccessType;
  accessCategory: CloudflareScopeAccessCategory;
  enabled: boolean;
}

export function classifyScopeAccessCategory(
  accessType: CloudflareScopeAccessType
): CloudflareScopeAccessCategory {
  if (
    accessType === 'read' ||
    accessType === 'content_read' ||
    accessType === 'metadata_read' ||
    accessType === 'monitoring' ||
    accessType === 'report'
  ) {
    return 'read';
  }
  if (accessType === 'admin' || accessType === 'revoke') {
    return 'admin';
  }
  return 'write';
}

/**
 * Canonical Registry of all 384 exact Cloudflare OAuth permission scopes,
 * arranged strictly by access category (read -> write -> admin).
 * Identifiers match Cloudflare's official OAuth 2.0 scope catalog verbatim.
 */
export const CLOUDFLARE_CANONICAL_SCOPES: readonly CloudflareCanonicalScopeDefinition[] = [
  {
    "scope": "access-acct.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Account Controls",
    "description": "Read and inspect Access account configuration and session revocations.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-app.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Applications",
    "description": "Read and inspect Zero Trust Access applications.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-audit-log.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Audit Logs",
    "secondaryServices": [
      "Analytics & Observability"
    ],
    "description": "Read and inspect Zero Trust Access user authentication audit logs.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-certificate.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access mTLS Certificates",
    "description": "Read and inspect Access mutual TLS client certificates.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-custom-page.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Custom Pages",
    "description": "Read and inspect Access login and block custom pages.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-device-posture.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Device Posture",
    "description": "Read and inspect Zero Trust device posture checks and integrations.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-group.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Groups",
    "description": "Read and inspect reusable Zero Trust Access policy groups.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-idp.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Identity Providers",
    "description": "Read and inspect SSO and SCIM identity provider integrations.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-key.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Signing Keys",
    "description": "Read and inspect Access JWT signing key rotation.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-org.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Organization",
    "description": "Read and inspect Zero Trust organization settings and user revocations.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-policy-test.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Policy Tester",
    "description": "Read and inspect Access policy evaluation tests.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-policy.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Policies",
    "description": "Read and inspect reusable Access allow/deny policies.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-population.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access User Populations",
    "description": "Read and inspect Access target user populations.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-saml-certificate.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access SAML Certificates",
    "description": "Read and inspect SAML identity provider certificates.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-scim-log.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access SCIM Logs",
    "secondaryServices": [
      "Analytics & Observability"
    ],
    "description": "Read and inspect SCIM provisioning synchronization logs.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-service-token.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Service Tokens",
    "description": "Read and inspect machine-to-machine Access service tokens.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-ssh-auditing.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access SSH Auditing",
    "description": "Read and inspect SSH session recording and auditing keys.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-tag.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Tags",
    "description": "Read and inspect Access application classification tags.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-users.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zero Trust Users",
    "description": "Read and inspect Zero Trust user directory entries and sessions.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zero Trust Access",
    "description": "Read and inspect Zero Trust Access applications and core sessions.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-analytics.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Account Analytics",
    "description": "Read and inspect account-wide Workers and edge analytics.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-api-gateway.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Account API Shield",
    "description": "Read and inspect account-level API Gateway and schema discovery.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-custom-asset.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Account Custom Assets",
    "description": "Read and inspect account custom error page assets.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-custom-error-rules.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Account Custom Error Rules",
    "description": "Read and inspect account-level custom error rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-custom-pages.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Account Custom Pages",
    "description": "Read and inspect account-level custom error pages.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-disable-esc.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Email Security Alerts (Account)",
    "description": "Read and inspect account-level Email Security Center disable controls.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-dns-settings.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Account DNS Settings",
    "description": "Read and inspect account-level DNS defaults.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-firewall-access-rules.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Account IP Access Rules",
    "description": "Read and inspect account-level IP firewall access rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-logs.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Account Logpush",
    "description": "Read and inspect account-level Logpush jobs and destinations.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-rule-lists.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Account IP & Redirect Lists",
    "description": "Read and inspect account bulk IP, ASN, and hostname lists.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-rulesets.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Account Rulesets",
    "description": "Read and inspect account Rulesets Engine phases and managed WAF deployments.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-security-center-insights.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Security Center (Account)",
    "description": "Read and inspect account security insights and posture findings.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-settings.read",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Account Settings",
    "description": "Read and inspect Cloudflare account configuration and metadata.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": true
  },
  {
    "scope": "account-ssl-and-certificates.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Account SSL/TLS",
    "description": "Read and inspect account SSL/TLS configurations and CA certificates.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-waf.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Account WAF",
    "description": "Read and inspect account-level Web Application Firewall rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "account-waiting-rooms.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Account Waiting Rooms",
    "description": "Read and inspect account Waiting Room inventory.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "address-maps.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Address Maps",
    "description": "Read and inspect custom egress and ingress IP address maps.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "agw.read",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "AI Gateway Core",
    "description": "Read and inspect AI Gateway proxy routing and model executions.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "ai-model.read",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Workers AI Models",
    "description": "Read and inspect Workers AI model catalog metadata and model configurations.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "ai-search.read",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "AI Search (AutoRAG)",
    "description": "Read and inspect AI Search document indexing, retrieval, and queries.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "ai.read",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Workers AI",
    "description": "Read and inspect Workers AI inference models, fine-tunes, and tasks.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "aiaudit.read",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "AI Audit",
    "description": "Read and inspect AI Crawler Audit analytics and bot blocking controls.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "aig.read",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "AI Gateway",
    "description": "Read and inspect AI Gateway gateways, logs, evaluations, and model runs.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "analytics.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Zone Analytics",
    "description": "Read and inspect zone traffic, firewall, and cache analytics.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "api-gateway.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "API Shield / Gateway",
    "description": "Read and inspect zone API endpoint discovery, schemas, and auth.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "argotunnel.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Cloudflare Tunnel",
    "secondaryServices": [
      "Security & Zero Trust"
    ],
    "description": "Read and inspect Cloudflare Tunnel configurations and ingress routes.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "artifacts.read",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Build & Package Artifacts",
    "description": "Read and inspect hosted build and package artifacts.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "audit-logs.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Audit Logs",
    "description": "Read and inspect Cloudflare account audit log trails and administrative activity.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "bot-management-feedback.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Bot Management Feedback",
    "description": "Read and inspect bot classification feedback reports.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "bot-management.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Bot Management",
    "description": "Read and inspect Bot Management and Super Bot Fight Mode settings.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "browser-rendering.read",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Browser Rendering",
    "description": "Read and inspect headless Browser Rendering sessions.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "cache-settings.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Cache Settings",
    "description": "Read and inspect zone cache rules, tiered cache, and Reserve.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "calls.read",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Calls",
    "description": "Read and inspect WebRTC SFU Calls applications and SFU sessions.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "casb.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudflare CASB",
    "description": "Read and inspect Cloud Access Security Broker SaaS integrations and findings.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "cf-agents.read",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Cloudflare Agents SDK",
    "description": "Read and inspect Cloudflare Agents deployments and runtime state.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "cfspeed.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Cloudflare Speed (Observatory)",
    "secondaryServices": [
      "Analytics & Observability"
    ],
    "description": "Read and inspect Cloudflare Speed (Observatory) network performance test results.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "challenge-widgets.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudflare Turnstile",
    "description": "Read and inspect Turnstile challenge widgets and sitekeys.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "chinanetwork-steering.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "China Network Steering",
    "description": "Read and inspect China Network traffic steering configurations.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "cloud-connector.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Cloud Connector",
    "description": "Read and inspect Cloud Connector object-storage routing rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "cloud-email-security.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloud Email Security",
    "description": "Read and inspect Cloudflare Area 1 / Cloud Email Security policies.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "cloudchamber.read",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Cloudchamber",
    "description": "Read and inspect Cloudchamber container deployments and VMs.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "cloudforce-one.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudforce One Threat Intel",
    "description": "Read and inspect Cloudforce One threat events and requests.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "config-settings.read",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Platform Config Settings",
    "description": "Read and inspect specialized platform configuration settings.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "connectivity-directory.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Connectivity Directory",
    "description": "Read and inspect private connectivity directory services and bindings.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "constellation.read",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Constellation AI",
    "description": "Read and inspect Constellation ONNX edge inference models.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "containers.read",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Cloudflare Containers",
    "description": "Read and inspect serverless container workloads and images.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "custom-dashboards.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Custom Dashboards",
    "description": "Read and inspect custom analytics dashboards and saved telemetry views.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "custom-errors.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Custom Error Rules",
    "description": "Read and inspect zone custom error response rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "custom-pages.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Custom Error Pages",
    "description": "Read and inspect zone custom HTML error pages.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "cws.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudflare Web Security (CWS)",
    "description": "Read and inspect Cloudflare Web Security (CWS) protection policies and posture.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "d1.read",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "D1 Databases",
    "description": "Read and inspect serverless D1 SQLite databases and queries.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "ddos-botnet-feed.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "DDoS Botnet Feed",
    "description": "Read and inspect DDoS botnet threat intelligence feeds.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "ddos-protection.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "DDoS Protection",
    "description": "Read and inspect L3/L4/L7 DDoS mitigation policies.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "dls.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Data Localization Suite",
    "secondaryServices": [
      "Security & Zero Trust"
    ],
    "description": "Read and inspect regional services and key localization rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "dns-firewall.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "DNS Firewall",
    "secondaryServices": [
      "Security & Zero Trust"
    ],
    "description": "Read and inspect DNS Firewall clusters and upstream resolvers.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "dns-view.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "DNS Views",
    "description": "Read and inspect internal DNS Views and split-horizon zones.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "dns.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "DNS Records",
    "description": "Read and inspect authoritative DNS records.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "domain-page-shield.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Domain Page Shield",
    "description": "Read and inspect domain-level Page Shield script policies.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "dynamic-redirect.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Dynamic Redirect Rules",
    "description": "Read and inspect dynamic URL redirect rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "email-routing-account-rule.read",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Email Routing Account Rules",
    "secondaryServices": [
      "DNS & Domains"
    ],
    "description": "Read and inspect account-level Email Routing policies.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "email-routing-address.read",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Email Routing Addresses",
    "description": "Read and inspect verified destination forwarding addresses.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "email-routing-rule.read",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Email Routing Rules",
    "secondaryServices": [
      "DNS & Domains"
    ],
    "description": "Read and inspect zone custom email routing rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "email-routing-suppression.read",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Email Routing Suppression",
    "description": "Read and inspect Email Routing bounce and suppression lists.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "email-security-dmarcreports.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "DMARC Management",
    "secondaryServices": [
      "DNS & Domains"
    ],
    "description": "Read and inspect DMARC aggregate report ingestion and policies.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "email-sending.read",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Email Sending",
    "description": "Read and inspect transactional outbound email domains and messages.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "fbm.read",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Feedback & Feature Management (FBM)",
    "description": "Read and inspect enterprise feature & billing administration controls.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "field-extractor.read",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Data Field Extractor",
    "description": "Read and inspect structured log/data field extraction schemas.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "firewall-for-ai.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Firewall for AI",
    "secondaryServices": [
      "Developer Platform & AI"
    ],
    "description": "Read and inspect AI prompt protection and PII inspection rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "firewall-services.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Firewall Rules & Services",
    "description": "Read and inspect zone IP access rules, Zone Lockdown, and UA rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "flagship.read",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Flagship Feature Flags",
    "description": "Read and inspect feature flags and runtime flag evaluations.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "fraud-detection-pii.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Fraud Detection PII",
    "description": "Read and inspect sensitive fraud PII inspection telemetry.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "fraud-detection.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Fraud Detection",
    "description": "Read and inspect fraud detection rules and risk settings.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "fraud-feedback.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Fraud Feedback",
    "description": "Read and inspect fraud detection feedback submissions.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "healthcheck.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Standalone Healthchecks",
    "description": "Read and inspect standalone origin health checks.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "http-ddos-managed-ruleset.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "HTTP DDoS Managed Ruleset",
    "description": "Read and inspect HTTP DDoS managed ruleset overrides.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "images.read",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Images",
    "description": "Read and inspect Cloudflare Images assets, variants, and signing keys.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "intel.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Security Threat Intel",
    "description": "Read and inspect IP, ASN, domain, and WHOIS threat intelligence.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "iot.read",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Cloudflare IoT / SIM",
    "description": "Read and inspect IoT SIM provisioning and cellular connectivity.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "ip-prefix-bgp-on-demand.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "BYOIP BGP On-Demand",
    "description": "Read and inspect on-demand BGP prefix advertisements.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "ip-prefix.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "BYOIP & IP Prefixes",
    "description": "Read and inspect leased and advertised IP prefixes.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "l4-ddos-managed-ruleset.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "L4 DDoS Managed Ruleset",
    "description": "Read and inspect Network/L4 DDoS managed ruleset overrides.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "load-balancers-account.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Account Load Balancers",
    "description": "Read and inspect account-level load balancing resources.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "load-balancers.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Load Balancers",
    "description": "Read and inspect zone load balancers and steering policies.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "load-balancing-monitors-and-pools.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Load Balancing Pools & Monitors",
    "description": "Read and inspect origin pools and active health monitors.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "logs.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Logpush & Edge Logs",
    "description": "Read and inspect zone Logpush jobs and Instant Logs.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "magic-firewall.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Magic Firewall",
    "secondaryServices": [
      "Network & Connectivity"
    ],
    "description": "Read and inspect Magic Transit/WAN packet firewall rulesets.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "magic-transit.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Magic Transit",
    "description": "Read and inspect Magic Transit tunnels, routes, and sites.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "magic-wan.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Magic WAN",
    "description": "Read and inspect Magic WAN connectors and branch routing.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "managed-headers.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Managed Transforms",
    "description": "Read and inspect managed HTTP request and response headers.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "mass-url-redirects.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Bulk URL Redirects",
    "description": "Read and inspect bulk redirect lists and rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "mcp-portals.read",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "MCP Portals",
    "secondaryServices": [
      "Security & Zero Trust"
    ],
    "description": "Read and inspect Model Context Protocol (MCP) server portals and policies.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "memberships.read",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Account Memberships",
    "description": "Read and inspect account memberships and invitations.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": true
  },
  {
    "scope": "messaging.read",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Messaging",
    "description": "Read and inspect messaging channels and notification delivery.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "moq.read",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Media over QUIC (MoQ)",
    "description": "Read and inspect low-latency Media over QUIC relays and streams.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "notifications.read",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Notifications",
    "description": "Read and inspect Cloudflare alert and notification policies.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": true
  },
  {
    "scope": "observability.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Cloudflare Observability",
    "description": "Read and inspect Cloudflare observability logs, metrics, and traces.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "origin.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Origin Routing & Controls",
    "description": "Read and inspect origin connection and routing policies.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "page-rules.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Page Rules",
    "description": "Read and inspect zone Page Rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "page-shield.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Page Shield",
    "description": "Read and inspect Page Shield client-side script monitors.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "page.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Page Shield & Edge Pages",
    "secondaryServices": [
      "Workers & Compute"
    ],
    "description": "Read and inspect zone Page Shield policies and page security.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "payments-gateway.read",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Billing & Payments Gateway",
    "description": "Read and inspect billing payment methods and gateway settings.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "pcaps-api.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Packet Captures (PCAPs)",
    "description": "Read and inspect Magic Transit/WAN packet capture jobs.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "precursor.read",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Precursor Threat Telemetry",
    "description": "Read and inspect Precursor specialized edge signal inspection.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "pubsub.read",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Cloudflare Pub/Sub",
    "description": "Read and inspect MQTT Pub/Sub brokers and namespaces.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "query-cache.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Query Cache",
    "description": "Read and inspect cache key query-string rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "queues.read",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Cloudflare Queues",
    "description": "Read and inspect message queues, producers, and consumers.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "r2-catalog-sql.read",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "R2 Data Catalog SQL",
    "description": "Read and inspect SQL queries against R2 Data Catalog tables.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "r2-catalog.read",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "R2 Data Catalog",
    "description": "Read and inspect R2 Iceberg tables and data catalog metadata.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "radar.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Cloudflare Radar",
    "description": "Read and inspect global Internet traffic and security Radar insights.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "rag.read",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Managed RAG",
    "description": "Read and inspect Managed Retrieval-Augmented Generation pipelines and queries.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "realtime.read",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Realtime",
    "description": "Read and inspect RealtimeKit meetings, rooms, and media infrastructure.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "registrar-domains.read",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Cloudflare Registrar",
    "secondaryServices": [
      "DNS & Domains"
    ],
    "description": "Read and inspect registered domain ownership and transfers.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": true
  },
  {
    "scope": "registrar-sandbox-domains.read",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Registrar Sandbox",
    "secondaryServices": [
      "DNS & Domains"
    ],
    "description": "Read and inspect sandbox domain registration and testing.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "reports-application-security-report.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Application Security Reports",
    "secondaryServices": [
      "Analytics & Observability"
    ],
    "description": "Read and inspect application security posture reports.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "request-tracer.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Cloudflare Trace",
    "description": "Read and inspect HTTP request execution trace simulations.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "resource-library.read",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Resource Library",
    "description": "Read and inspect account resource library entries.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": true
  },
  {
    "scope": "resource-sharing.read",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Resource Sharing",
    "description": "Read and inspect cross-account resource shares.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": true
  },
  {
    "scope": "response-compression.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Response Compression",
    "description": "Read and inspect HTTP response compression rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "sanitize.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Content Sanitization",
    "description": "Read and inspect security content sanitization policies.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "secrets-store.read",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Secrets Store",
    "secondaryServices": [
      "Security & Zero Trust"
    ],
    "description": "Read and inspect account-wide Secrets Store stores and encrypted secrets.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "select-configuration.read",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Select Configuration",
    "description": "Read and inspect custom Cloudflare product configuration profiles.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "snippets.read",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Cloudflare Snippets",
    "description": "Read and inspect edge HTTP Snippets.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "ssl-and-certificates.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "SSL/TLS Certificates",
    "description": "Read and inspect zone custom, edge, and Universal SSL certificates.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "stream.read",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Stream",
    "description": "Read and inspect Stream video uploads, live inputs, and playback.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "tag.read",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Resource Tags",
    "description": "Read and inspect organization resource tags.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": true
  },
  {
    "scope": "teams-cds-compute-account.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Gateway Compute Accounts",
    "description": "Read and inspect Cloudflare One data-scan compute accounts.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "teams-connector-cloudflared.monitoring",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudflared Connectors",
    "secondaryServices": [
      "Network & Connectivity"
    ],
    "description": "Monitor health and telemetry for Zero Trust Cloudflared tunnel connectors.",
    "accessType": "monitoring",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "teams-connector-cloudflared.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudflared Connectors",
    "secondaryServices": [
      "Network & Connectivity"
    ],
    "description": "Read and inspect Zero Trust Cloudflared tunnel connectors.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "teams-connector-warp.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "WARP Device Connectors",
    "description": "Read and inspect Zero Trust WARP client device registrations.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "teams-connectors.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zero Trust Connectors",
    "description": "Read and inspect Zero Trust private network connectors.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "teams-dex.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Digital Experience Monitoring (DEX)",
    "secondaryServices": [
      "Analytics & Observability"
    ],
    "description": "Read and inspect Zero Trust DEX synthetic tests and telemetry.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "teams-networks.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zero Trust Private Networks",
    "secondaryServices": [
      "Network & Connectivity"
    ],
    "description": "Read and inspect Zero Trust virtual networks and CIDR routes.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "teams-pii.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Gateway PII & DLP Profiles",
    "description": "Read and inspect Zero Trust Data Loss Prevention PII inspection logs.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "teams-resilience.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zero Trust Resilience",
    "description": "Read and inspect Zero Trust connectivity resilience policies.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "teams.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudflare One / Gateway",
    "description": "Read and inspect Zero Trust Gateway DNS, HTTP, and network policies.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "teams.report",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudflare One / Gateway",
    "description": "Generate compliance and usage reports for Zero Trust Gateway DNS, HTTP, and network policies.",
    "accessType": "report",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "transform-rules.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Transform Rules",
    "description": "Read and inspect HTTP URL and header transform rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "trust-and-safety.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Trust & Safety",
    "description": "Read and inspect abuse and Trust & Safety compliance records.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "url-scanner.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "URL Scanner",
    "secondaryServices": [
      "Security & Zero Trust",
      "Analytics & Observability"
    ],
    "description": "Read and inspect URL inspection scans and reports.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "user-details.read",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "User Profile & Details",
    "description": "Read and inspect authenticated user profile details.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": true
  },
  {
    "scope": "vectorize.read",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Cloudflare Vectorize",
    "secondaryServices": [
      "Developer Platform & AI"
    ],
    "description": "Read and inspect vector embeddings indexes and queries.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "waiting-rooms.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Waiting Rooms",
    "description": "Read and inspect zone Waiting Room virtual queues.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "web3-hostnames.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Web3 Gateways",
    "description": "Read and inspect IPFS and Ethereum Web3 hostnames.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "websearch.read",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Cloudflare Web Search",
    "description": "Read and inspect managed web search indexes and AI grounding runs.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "workers-ci.read",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Workers Builds (CI)",
    "description": "Read and inspect Workers CI build pipelines and deployments.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "workers-kv-storage.read",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Workers KV",
    "description": "Read and inspect Workers KV namespaces and key-value pairs.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "workers-observability.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Workers Observability",
    "description": "Read and inspect Workers invocation logs, traces, and metrics.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "workers-r2-bucket-item.read",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "R2 Bucket Objects",
    "description": "Read and inspect objects stored inside R2 buckets.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "workers-r2.read",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "R2 Object Storage",
    "description": "Read and inspect R2 buckets, lifecycle rules, and CORS configuration.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "workers-scripts.content_read",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Workers Scripts",
    "description": "Read deployed Workers script source bundles and content.",
    "accessType": "content_read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "workers-scripts.metadata_read",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Workers Scripts",
    "description": "Read Workers script metadata, versions, and deployment configuration without source content.",
    "accessType": "metadata_read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "workers-tail.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Workers Live Tail",
    "description": "Read and inspect real-time Workers log tailing sessions.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "zaraz.read",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Zaraz",
    "description": "Read and inspect Zaraz third-party tag manager tools and triggers.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "zone-access.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zone Access Applications",
    "description": "Read and inspect zone-scoped Zero Trust Access applications.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "zone-custom-asset.read",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Zone Custom Assets",
    "description": "Read and inspect zone custom error page assets.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "zone-disable-esc.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Email Security Alerts (Zone)",
    "description": "Read and inspect zone-level Email Security Center disable controls.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "zone-dns-settings.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Zone DNS Settings",
    "description": "Read and inspect zone-level DNS settings and DNSSEC options.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "zone-observability.read",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Zone Observability",
    "description": "Read and inspect zone-level telemetry and diagnostics.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "zone-security-center-insights.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Security Center (Zone)",
    "description": "Read and inspect zone security insights and posture findings.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "zone-security-center-partner-assets.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Security Center Partner Assets",
    "description": "Read and inspect partner-integrated Security Center assets for zones.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "zone-settings.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Zone Settings",
    "description": "Read and inspect zone HTTP, TLS, and performance settings.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "zone-transform-rules.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Zone Transform Rules",
    "description": "Read and inspect zone-scoped transform rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "zone-versioning.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Zone Versioning",
    "description": "Read and inspect zone configuration versions and environments.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "zone-waf.read",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zone WAF",
    "description": "Read and inspect zone Web Application Firewall packages and rules.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "zone.read",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Zones",
    "description": "Read and inspect Cloudflare DNS zones and onboarding state.",
    "accessType": "read",
    "accessCategory": "read",
    "enabled": false
  },
  {
    "scope": "access-acct.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Account Controls",
    "description": "Create, update, and delete Access account configuration and session revocations.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-app.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Applications",
    "description": "Create, update, and delete Zero Trust Access applications.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-certificate.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access mTLS Certificates",
    "description": "Create, update, and delete Access mutual TLS client certificates.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-custom-page.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Custom Pages",
    "description": "Create, update, and delete Access login and block custom pages.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-device-posture.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Device Posture",
    "description": "Create, update, and delete Zero Trust device posture checks and integrations.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-group.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Groups",
    "description": "Create, update, and delete reusable Zero Trust Access policy groups.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-idp.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Identity Providers",
    "description": "Create, update, and delete SSO and SCIM identity provider integrations.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-key.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Signing Keys",
    "description": "Create, update, and delete Access JWT signing key rotation.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-org.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Organization",
    "description": "Create, update, and delete Zero Trust organization settings and user revocations.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-policy-test.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Policy Tester",
    "description": "Create, update, and delete Access policy evaluation tests.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-policy.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Policies",
    "description": "Create, update, and delete reusable Access allow/deny policies.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-population.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access User Populations",
    "description": "Create, update, and delete Access target user populations.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-saml-certificate.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access SAML Certificates",
    "description": "Create, update, and delete SAML identity provider certificates.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-seats.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zero Trust Seats",
    "description": "Create, update, and delete Zero Trust user seat assignments.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-service-token.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Service Tokens",
    "description": "Create, update, and delete machine-to-machine Access service tokens.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-ssh-auditing.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access SSH Auditing",
    "description": "Create, update, and delete SSH session recording and auditing keys.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-tag.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Tags",
    "description": "Create, update, and delete Access application classification tags.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-users.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zero Trust Users",
    "description": "Create, update, and delete Zero Trust user directory entries and sessions.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zero Trust Access",
    "description": "Create, update, and delete Zero Trust Access applications and core sessions.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-api-gateway.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Account API Shield",
    "description": "Create, update, and delete account-level API Gateway and schema discovery.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-api-tokens.write",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Account API Tokens",
    "description": "Create, update, and manage account-owned Cloudflare API tokens.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-custom-asset.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Account Custom Assets",
    "description": "Create, update, and delete account custom error page assets.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-custom-error-rules.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Account Custom Error Rules",
    "description": "Create, update, and delete account-level custom error rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-custom-pages.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Account Custom Pages",
    "description": "Create, update, and delete account-level custom error pages.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-disable-esc.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Email Security Alerts (Account)",
    "description": "Create, update, and delete account-level Email Security Center disable controls.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-dns-settings.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Account DNS Settings",
    "description": "Create, update, and delete account-level DNS defaults.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-firewall-access-rules.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Account IP Access Rules",
    "description": "Create, update, and delete account-level IP firewall access rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-logs.write",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Account Logpush",
    "description": "Create, update, and delete account-level Logpush jobs and destinations.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-rule-lists.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Account IP & Redirect Lists",
    "description": "Create, update, and delete account bulk IP, ASN, and hostname lists.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-rulesets.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Account Rulesets",
    "description": "Create, update, and delete account Rulesets Engine phases and managed WAF deployments.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-security-center-insights.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Security Center (Account)",
    "description": "Create, update, and delete account security insights and posture findings.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-security-center-partner-integrations.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Security Center Partner Integrations",
    "description": "Create, update, and manage Security Center partner integrations for the account.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-settings.write",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Account Settings",
    "description": "Create, update, and delete Cloudflare account configuration and metadata.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-ssl-and-certificates.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Account SSL/TLS",
    "description": "Create, update, and delete account SSL/TLS configurations and CA certificates.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "account-waf.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Account WAF",
    "description": "Create, update, and delete account-level Web Application Firewall rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "address-maps.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Address Maps",
    "description": "Create, update, and delete custom egress and ingress IP address maps.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "agent-memory.write",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Agent State & Memory",
    "secondaryServices": [
      "Developer Platform & AI"
    ],
    "description": "Create, update, and delete persistent AI agent memory storage.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "agw.run",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "AI Gateway Core",
    "description": "Execute runtime inference or workflows for AI Gateway proxy routing and model executions.",
    "accessType": "run",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "agw.write",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "AI Gateway Core",
    "description": "Create, update, and delete AI Gateway proxy routing and model executions.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "ai-model.write",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Workers AI Models",
    "description": "Create, update, and manage Workers AI custom models and model configurations.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "ai-search.index",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "AI Search (AutoRAG)",
    "description": "Index and refresh corpus documents for AI Search document indexing, retrieval, and queries.",
    "accessType": "index",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "ai-search.run",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "AI Search (AutoRAG)",
    "description": "Execute runtime inference or workflows for AI Search document indexing, retrieval, and queries.",
    "accessType": "run",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "ai-search.write",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "AI Search (AutoRAG)",
    "description": "Create, update, and delete AI Search document indexing, retrieval, and queries.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "ai.write",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Workers AI",
    "description": "Create, update, and delete Workers AI inference models, fine-tunes, and tasks.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "aiaudit.write",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "AI Audit",
    "description": "Create, update, and delete AI Crawler Audit analytics and bot blocking controls.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "aig.run",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "AI Gateway",
    "description": "Execute runtime inference or workflows for AI Gateway gateways, logs, evaluations, and model runs.",
    "accessType": "run",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "aig.write",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "AI Gateway",
    "description": "Create, update, and delete AI Gateway gateways, logs, evaluations, and model runs.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "api-gateway.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "API Shield / Gateway",
    "description": "Create, update, and delete zone API endpoint discovery, schemas, and auth.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "apps.write",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Cloudflare Apps",
    "description": "Create, update, and delete installed Cloudflare edge apps.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "argotunnel.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Cloudflare Tunnel",
    "secondaryServices": [
      "Security & Zero Trust"
    ],
    "description": "Create, update, and delete Cloudflare Tunnel configurations and ingress routes.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "artifacts.write",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Build & Package Artifacts",
    "description": "Create, update, and delete hosted build and package artifacts.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "bot-management-feedback.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Bot Management Feedback",
    "description": "Create, update, and delete bot classification feedback reports.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "bot-management.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Bot Management",
    "description": "Create, update, and delete Bot Management and Super Bot Fight Mode settings.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "browser-rendering.write",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Browser Rendering",
    "description": "Create, update, and delete headless Browser Rendering sessions.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "cache-settings.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Cache Settings",
    "description": "Create, update, and delete zone cache rules, tiered cache, and Reserve.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "cache.purge",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Cache Purge",
    "description": "Perform edge cache invalidation and purge operations.",
    "accessType": "purge",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "calls.write",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Calls",
    "description": "Create, update, and delete WebRTC SFU Calls applications and SFU sessions.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "casb.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudflare CASB",
    "description": "Create, update, and delete Cloud Access Security Broker SaaS integrations and findings.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "cf-agents.write",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Cloudflare Agents SDK",
    "description": "Create, update, and delete Cloudflare Agents deployments and runtime state.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "cfspeed.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Cloudflare Speed (Observatory)",
    "secondaryServices": [
      "Analytics & Observability"
    ],
    "description": "Trigger and manage Cloudflare Speed (Observatory) performance tests and schedules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "challenge-widgets.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudflare Turnstile",
    "description": "Create, update, and delete Turnstile challenge widgets and sitekeys.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "chinanetwork-steering.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "China Network Steering",
    "description": "Create, update, and delete China Network traffic steering configurations.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "cloud-connector.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Cloud Connector",
    "description": "Create, update, and delete Cloud Connector object-storage routing rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "cloud-email-security.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloud Email Security",
    "description": "Create, update, and delete Cloudflare Area 1 / Cloud Email Security policies.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "cloudchamber.write",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Cloudchamber",
    "description": "Create, update, and delete Cloudchamber container deployments and VMs.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "cloudforce-one.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudforce One Threat Intel",
    "description": "Create, update, and delete Cloudforce One threat events and requests.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "config-settings.write",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Platform Config Settings",
    "description": "Create, update, and delete specialized platform configuration settings.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "connectivity-directory.bind",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Connectivity Directory",
    "description": "Attach resource and service bindings for private connectivity directory services and bindings.",
    "accessType": "bind",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "constellation.write",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Constellation AI",
    "description": "Create, update, and delete Constellation ONNX edge inference models.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "containers.write",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Cloudflare Containers",
    "description": "Create, update, and delete serverless container workloads and images.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "custom-dashboards.write",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Custom Dashboards",
    "description": "Create, update, and delete custom analytics dashboards and saved telemetry views.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "custom-errors.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Custom Error Rules",
    "description": "Create, update, and delete zone custom error response rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "custom-pages.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Custom Error Pages",
    "description": "Create, update, and delete zone custom HTML error pages.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "cws.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudflare Web Security (CWS)",
    "description": "Create, update, and manage Cloudflare Web Security (CWS) protection policies.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "d1.write",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "D1 Databases",
    "description": "Create, update, and delete serverless D1 SQLite databases and queries.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "ddos-botnet-feed.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "DDoS Botnet Feed",
    "description": "Create, update, and delete DDoS botnet threat intelligence feeds.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "ddos-protection.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "DDoS Protection",
    "description": "Create, update, and delete L3/L4/L7 DDoS mitigation policies.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "dls.write",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Data Localization Suite",
    "secondaryServices": [
      "Security & Zero Trust"
    ],
    "description": "Create, update, and delete regional services and key localization rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "dns-firewall.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "DNS Firewall",
    "secondaryServices": [
      "Security & Zero Trust"
    ],
    "description": "Create, update, and delete DNS Firewall clusters and upstream resolvers.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "dns-view.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "DNS Views",
    "description": "Create, update, and delete internal DNS Views and split-horizon zones.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "dns.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "DNS Records",
    "description": "Create, update, and delete authoritative DNS records.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "domain-page.shield",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Domain Page Shield",
    "description": "Manage client-side script protection for domain-level Page Shield protection.",
    "accessType": "shield",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "dynamic-redirect.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Dynamic Redirect Rules",
    "description": "Create, update, and delete dynamic URL redirect rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "email-routing-address.write",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Email Routing Addresses",
    "description": "Create, update, and delete verified destination forwarding addresses.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "email-routing-rule.write",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Email Routing Rules",
    "secondaryServices": [
      "DNS & Domains"
    ],
    "description": "Create, update, and delete zone custom email routing rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "email-routing-suppression.write",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Email Routing Suppression",
    "description": "Create, update, and delete Email Routing bounce and suppression lists.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "email-security-dmarcreports.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "DMARC Management",
    "secondaryServices": [
      "DNS & Domains"
    ],
    "description": "Create, update, and delete DMARC aggregate report ingestion and policies.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "email-sending.write",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Email Sending",
    "description": "Create, update, and delete transactional outbound email domains and messages.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "fbm.write",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Feedback & Feature Management (FBM)",
    "description": "Create, update, and delete enterprise feature & billing administration controls.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "field-extractor.write",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Data Field Extractor",
    "description": "Create, update, and delete structured log/data field extraction schemas.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "firewall-for-ai.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Firewall for AI",
    "secondaryServices": [
      "Developer Platform & AI"
    ],
    "description": "Create, update, and delete AI prompt protection and PII inspection rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "firewall-services.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Firewall Rules & Services",
    "description": "Create, update, and delete zone IP access rules, Zone Lockdown, and UA rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "flagship.write",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Flagship Feature Flags",
    "description": "Create, update, and delete feature flags and runtime flag evaluations.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "fraud-detection.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Fraud Detection",
    "description": "Create, update, and delete fraud detection rules and risk settings.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "fraud-events.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Fraud Events",
    "description": "Create, update, and delete fraud signal event ingestion.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "fraud-feedback.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Fraud Feedback",
    "description": "Create, update, and delete fraud detection feedback submissions.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "healthcheck.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Standalone Healthchecks",
    "description": "Create, update, and delete standalone origin health checks.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "http-applications.write",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "HTTP Applications",
    "description": "Create, update, and delete HTTP application routing definitions.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "http-ddos-managed-ruleset.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "HTTP DDoS Managed Ruleset",
    "description": "Create, update, and delete HTTP DDoS managed ruleset overrides.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "hyperdrive-planetscale.setup",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Hyperdrive Integrations",
    "secondaryServices": [
      "Storage & Data"
    ],
    "description": "Provision and configure Hyperdrive PlanetScale database acceleration setup.",
    "accessType": "setup",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "images.write",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Images",
    "description": "Create, update, and delete Cloudflare Images assets, variants, and signing keys.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "integration.write",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Partner Integrations",
    "description": "Create, update, and delete external partner marketplace integrations.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "intel.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Security Threat Intel",
    "description": "Create, update, and delete IP, ASN, domain, and WHOIS threat intelligence.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "iot.write",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Cloudflare IoT / SIM",
    "description": "Create, update, and delete IoT SIM provisioning and cellular connectivity.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "ip-prefix-bgp-on-demand.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "BYOIP BGP On-Demand",
    "description": "Create, update, and delete on-demand BGP prefix advertisements.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "ip-prefix.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "BYOIP & IP Prefixes",
    "description": "Create, update, and delete leased and advertised IP prefixes.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "load-balancers-account.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Account Load Balancers",
    "description": "Create, update, and delete account-level load balancing resources.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "load-balancers.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Load Balancers",
    "description": "Create, update, and delete zone load balancers and steering policies.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "load-balancing-monitors-and-pools.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Load Balancing Pools & Monitors",
    "description": "Create, update, and delete origin pools and active health monitors.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "logs.write",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Logpush & Edge Logs",
    "description": "Create, update, and delete zone Logpush jobs and Instant Logs.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "magic-firewall.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Magic Firewall",
    "secondaryServices": [
      "Network & Connectivity"
    ],
    "description": "Create, update, and delete Magic Transit/WAN packet firewall rulesets.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "magic-transit.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Magic Transit",
    "description": "Create, update, and delete Magic Transit tunnels, routes, and sites.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "magic-wan.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Magic WAN",
    "description": "Create, update, and delete Magic WAN connectors and branch routing.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "managed-headers.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Managed Transforms",
    "description": "Create, update, and delete managed HTTP request and response headers.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "mass-url-redirects.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Bulk URL Redirects",
    "description": "Create, update, and delete bulk redirect lists and rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "mcp-portals.write",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "MCP Portals",
    "secondaryServices": [
      "Security & Zero Trust"
    ],
    "description": "Create, update, and delete Model Context Protocol (MCP) server portals and policies.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "memberships.write",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Account Memberships",
    "description": "Create, update, and delete account memberships and invitations.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "messaging.edit",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Messaging",
    "description": "Edit and manage messaging channels and notification delivery.",
    "accessType": "edit",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "moq.write",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Media over QUIC (MoQ)",
    "description": "Create, update, and delete low-latency Media over QUIC relays and streams.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "notifications.write",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Notifications",
    "description": "Create, update, and delete Cloudflare alert and notification policies.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "observability.write",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Cloudflare Observability",
    "description": "Create, update, and manage Cloudflare observability logging and telemetry configuration.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "origin.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Origin Routing & Controls",
    "description": "Create, update, and delete origin connection and routing policies.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "page-rules.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Page Rules",
    "description": "Create, update, and delete zone Page Rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "page.shield",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Page Shield & Edge Pages",
    "secondaryServices": [
      "Workers & Compute"
    ],
    "description": "Manage client-side script protection for zone Page Shield policies and page security.",
    "accessType": "shield",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "page.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Page Shield & Edge Pages",
    "secondaryServices": [
      "Workers & Compute"
    ],
    "description": "Create, update, and delete zone Page Shield policies and page security.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "payments-gateway.write",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Billing & Payments Gateway",
    "description": "Create, update, and delete billing payment methods and gateway settings.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "pcaps-api.write",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Packet Captures (PCAPs)",
    "description": "Create, update, and delete Magic Transit/WAN packet capture jobs.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "pipelines.send",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Cloudflare Pipelines",
    "description": "Send and ingest streaming records into streaming data ingestion Pipelines and events.",
    "accessType": "send",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "pipelines.write",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Cloudflare Pipelines",
    "description": "Create, update, and delete streaming data ingestion Pipelines and events.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "precursor.write",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Precursor Threat Telemetry",
    "description": "Create, update, and delete Precursor specialized edge signal inspection.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "pubsub.write",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Cloudflare Pub/Sub",
    "description": "Create, update, and delete MQTT Pub/Sub brokers and namespaces.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "query-cache.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Query Cache",
    "description": "Create, update, and delete cache key query-string rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "queues.write",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Cloudflare Queues",
    "description": "Create, update, and delete message queues, producers, and consumers.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "r2-catalog.write",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "R2 Data Catalog",
    "description": "Create, update, and delete R2 Iceberg tables and data catalog metadata.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "rag.run",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Managed RAG",
    "description": "Execute runtime inference or workflows for Managed Retrieval-Augmented Generation pipelines and queries.",
    "accessType": "run",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "rag.write",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Managed RAG",
    "description": "Create, update, and delete Managed Retrieval-Augmented Generation pipelines and queries.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "realtime.write",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Realtime",
    "description": "Create, update, and delete RealtimeKit meetings, rooms, and media infrastructure.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "resource-library.write",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Resource Library",
    "description": "Create, update, and delete account resource library entries.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "response-compression.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Response Compression",
    "description": "Create, update, and delete HTTP response compression rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "sanitize.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Content Sanitization",
    "description": "Create, update, and delete security content sanitization policies.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "scim-provisioning.write",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "SCIM Provisioning",
    "description": "Create, update, and manage SCIM identity directory provisioning settings.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "secrets-store.write",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Secrets Store",
    "secondaryServices": [
      "Security & Zero Trust"
    ],
    "description": "Create, update, and delete account-wide Secrets Store stores and encrypted secrets.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "select-configuration.write",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Select Configuration",
    "description": "Create, update, and delete custom Cloudflare product configuration profiles.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "snippets.write",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Cloudflare Snippets",
    "description": "Create, update, and delete edge HTTP Snippets.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "ssl-and-certificates.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "SSL/TLS Certificates",
    "description": "Create, update, and delete zone custom, edge, and Universal SSL certificates.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "stream.write",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Stream",
    "description": "Create, update, and delete Stream video uploads, live inputs, and playback.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "tag.write",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Resource Tags",
    "description": "Create, update, and delete organization resource tags.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "teams-cds-compute-account.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Gateway Compute Accounts",
    "description": "Create, update, and delete Cloudflare One data-scan compute accounts.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "teams-connector-cloudflared.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudflared Connectors",
    "secondaryServices": [
      "Network & Connectivity"
    ],
    "description": "Create, update, and delete Zero Trust Cloudflared tunnel connectors.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "teams-connector-warp.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "WARP Device Connectors",
    "description": "Create, update, and delete Zero Trust WARP client device registrations.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "teams-connectors.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zero Trust Connectors",
    "description": "Create, update, and delete Zero Trust private network connectors.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "teams-dex.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Digital Experience Monitoring (DEX)",
    "secondaryServices": [
      "Analytics & Observability"
    ],
    "description": "Create, update, and delete Zero Trust DEX synthetic tests and telemetry.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "teams-networks.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zero Trust Private Networks",
    "secondaryServices": [
      "Network & Connectivity"
    ],
    "description": "Create, update, and delete Zero Trust virtual networks and CIDR routes.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "teams-resilience.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zero Trust Resilience",
    "description": "Create, update, and delete Zero Trust connectivity resilience policies.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "teams-secure.location",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Gateway DNS Locations",
    "description": "Manage resolver location configurations for Zero Trust Gateway DNS resolver locations.",
    "accessType": "location",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "teams.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Cloudflare One / Gateway",
    "description": "Create, update, and delete Zero Trust Gateway DNS, HTTP, and network policies.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "transform-rules.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Transform Rules",
    "description": "Create, update, and delete HTTP URL and header transform rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "trust-and-safety.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Trust & Safety",
    "description": "Create, update, and delete abuse and Trust & Safety compliance records.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "trust-api-assessments.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Trust API Assessments",
    "description": "Create, update, and submit security trust assessments via Cloudflare Trust API.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "url-scanner.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "URL Scanner",
    "secondaryServices": [
      "Security & Zero Trust",
      "Analytics & Observability"
    ],
    "description": "Create, update, and delete URL inspection scans and reports.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "user-api-tokens.write",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "User API Tokens",
    "description": "Create, update, and delete user API tokens.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "user-details.write",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "User Profile & Details",
    "description": "Create, update, and delete authenticated user profile details.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "vectorize.write",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Cloudflare Vectorize",
    "secondaryServices": [
      "Developer Platform & AI"
    ],
    "description": "Create, update, and delete vector embeddings indexes and queries.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "waiting-rooms.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Waiting Rooms",
    "description": "Create, update, and delete zone Waiting Room virtual queues.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "web3-hostnames.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Web3 Gateways",
    "description": "Create, update, and delete IPFS and Ethereum Web3 hostnames.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "websearch.run",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Cloudflare Web Search",
    "description": "Execute runtime inference or workflows for managed web search indexes and AI grounding runs.",
    "accessType": "run",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "websearch.write",
    "groupId": "developer_platform_ai",
    "group": "Developer Platform & AI",
    "service": "Cloudflare Web Search",
    "description": "Create, update, and delete managed web search indexes and AI grounding runs.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "workers-ci.write",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Workers Builds (CI)",
    "description": "Create, update, and delete Workers CI build pipelines and deployments.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "workers-kv-storage.write",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "Workers KV",
    "description": "Create, update, and delete Workers KV namespaces and key-value pairs.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "workers-observability-telemetry.write",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Workers Telemetry Ingest",
    "description": "Create, update, and delete Workers OpenTelemetry ingestion streams.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "workers-observability.write",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Workers Observability",
    "description": "Create, update, and delete Workers invocation logs, traces, and metrics.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "workers-r2-bucket-item.write",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "R2 Bucket Objects",
    "description": "Create, update, and delete objects stored inside R2 buckets.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "workers-r2.write",
    "groupId": "storage_data",
    "group": "Storage & Data",
    "service": "R2 Object Storage",
    "description": "Create, update, and delete R2 buckets, lifecycle rules, and CORS configuration.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "workers-routes.write",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Workers Routes",
    "description": "Create, update, and delete Workers zone route patterns.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "workers-scripts.edit",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Workers Scripts",
    "description": "Upload, edit, and deploy Workers scripts, modules, and bindings.",
    "accessType": "edit",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "zaraz.edit",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Zaraz",
    "description": "Edit and manage Zaraz third-party tag manager tools and triggers.",
    "accessType": "edit",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "zaraz.write",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Zaraz",
    "description": "Create, update, and delete Zaraz third-party tag manager tools and triggers.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "zone-access.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zone Access Applications",
    "description": "Create, update, and delete zone-scoped Zero Trust Access applications.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "zone-custom-asset.write",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Zone Custom Assets",
    "description": "Create, update, and delete zone custom error page assets.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "zone-disable-esc.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Email Security Alerts (Zone)",
    "description": "Create, update, and delete zone-level Email Security Center disable controls.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "zone-dns-settings.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Zone DNS Settings",
    "description": "Create, update, and delete zone-level DNS settings and DNSSEC options.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "zone-observability.write",
    "groupId": "analytics_observability",
    "group": "Analytics & Observability",
    "service": "Zone Observability",
    "description": "Create, update, and delete zone-level telemetry and diagnostics.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "zone-security-center-insights.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Security Center (Zone)",
    "description": "Create, update, and delete zone security insights and posture findings.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "zone-settings.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Zone Settings",
    "description": "Create, update, and delete zone HTTP, TLS, and performance settings.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "zone-transform-rules.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Zone Transform Rules",
    "description": "Create, update, and delete zone-scoped transform rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "zone-versioning.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Zone Versioning",
    "description": "Create, update, and delete zone configuration versions and environments.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "zone-waf.write",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zone WAF",
    "description": "Create, update, and delete zone Web Application Firewall packages and rules.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "zone.write",
    "groupId": "dns_domains",
    "group": "DNS & Domains",
    "service": "Zones",
    "description": "Create, update, and delete Cloudflare DNS zones and onboarding state.",
    "accessType": "write",
    "accessCategory": "write",
    "enabled": false
  },
  {
    "scope": "access-acct.revoke",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Account Controls",
    "description": "Revoke active sessions or tokens for Access account configuration and session revocations.",
    "accessType": "revoke",
    "accessCategory": "admin",
    "enabled": false
  },
  {
    "scope": "access-app.revoke",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Applications",
    "description": "Revoke active sessions or tokens for Zero Trust Access applications.",
    "accessType": "revoke",
    "accessCategory": "admin",
    "enabled": false
  },
  {
    "scope": "access-org.revoke",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Access Organization",
    "description": "Revoke active sessions or tokens for Zero Trust organization settings and user revocations.",
    "accessType": "revoke",
    "accessCategory": "admin",
    "enabled": false
  },
  {
    "scope": "access.revoke",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zero Trust Access",
    "description": "Revoke active sessions or tokens for Zero Trust Access applications and core sessions.",
    "accessType": "revoke",
    "accessCategory": "admin",
    "enabled": false
  },
  {
    "scope": "connectivity-directory.admin",
    "groupId": "network_connectivity",
    "group": "Network & Connectivity",
    "service": "Connectivity Directory",
    "description": "Full administrative control over private connectivity directory services and bindings.",
    "accessType": "admin",
    "accessCategory": "admin",
    "enabled": false
  },
  {
    "scope": "fbm.admin",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Feedback & Feature Management (FBM)",
    "description": "Full administrative control over enterprise feature & billing administration controls.",
    "accessType": "admin",
    "accessCategory": "admin",
    "enabled": false
  },
  {
    "scope": "realtime.admin",
    "groupId": "media_communications",
    "group": "Media & Communications",
    "service": "Cloudflare Realtime",
    "description": "Full administrative control over RealtimeKit meetings, rooms, and media infrastructure.",
    "accessType": "admin",
    "accessCategory": "admin",
    "enabled": false
  },
  {
    "scope": "registrar-domains.admin",
    "groupId": "account_identity",
    "group": "Account & Identity",
    "service": "Cloudflare Registrar",
    "secondaryServices": [
      "DNS & Domains"
    ],
    "description": "Full administrative control over registered domain ownership and transfers.",
    "accessType": "admin",
    "accessCategory": "admin",
    "enabled": false
  },
  {
    "scope": "registrar-sandbox-domains.admin",
    "groupId": "advanced_specialized",
    "group": "Advanced & Specialized Services",
    "service": "Registrar Sandbox",
    "secondaryServices": [
      "DNS & Domains"
    ],
    "description": "Full administrative control over sandbox domain registration and testing.",
    "accessType": "admin",
    "accessCategory": "admin",
    "enabled": false
  },
  {
    "scope": "workers-scripts.admin",
    "groupId": "workers_compute",
    "group": "Workers & Compute",
    "service": "Workers Scripts",
    "description": "Full administrative control over Workers scripts, bindings, and destructive script operations.",
    "accessType": "admin",
    "accessCategory": "admin",
    "enabled": false
  },
  {
    "scope": "zone-access.revoke",
    "groupId": "security_zero_trust",
    "group": "Security & Zero Trust",
    "service": "Zone Access Applications",
    "description": "Revoke active sessions or tokens for zone-scoped Zero Trust Access applications.",
    "accessType": "revoke",
    "accessCategory": "admin",
    "enabled": false
  }
];

export const CLOUDFLARE_SCOPE_MAP = new Map<string, CloudflareCanonicalScopeDefinition>(
  CLOUDFLARE_CANONICAL_SCOPES.map((entry) => [entry.scope, entry])
);

export const CLOUDFLARE_SCOPE_SET = new Set<string>(
  CLOUDFLARE_CANONICAL_SCOPES.map((entry) => entry.scope)
);

export function getCanonicalScopeDefinition(
  scope: string
): CloudflareCanonicalScopeDefinition | undefined {
  return CLOUDFLARE_SCOPE_MAP.get(scope);
}

export function listScopesByGroup(
  groupId: CloudflarePermissionGroupId
): CloudflareCanonicalScopeDefinition[] {
  return CLOUDFLARE_CANONICAL_SCOPES.filter((entry) => entry.groupId === groupId);
}

export function listScopesByAccessCategory(
  accessCategory: CloudflareScopeAccessCategory
): CloudflareCanonicalScopeDefinition[] {
  return CLOUDFLARE_CANONICAL_SCOPES.filter((entry) => entry.accessCategory === accessCategory);
}

export function searchCanonicalScopes(query: string): CloudflareCanonicalScopeDefinition[] {
  const q = query.trim().toLowerCase();
  if (!q) return [...CLOUDFLARE_CANONICAL_SCOPES];
  return CLOUDFLARE_CANONICAL_SCOPES.filter(
    (entry) =>
      entry.scope.toLowerCase().includes(q) ||
      entry.service.toLowerCase().includes(q) ||
      entry.group.toLowerCase().includes(q) ||
      entry.description.toLowerCase().includes(q) ||
      entry.accessType.toLowerCase().includes(q) ||
      entry.accessCategory.toLowerCase().includes(q) ||
      (entry.secondaryServices || []).some((sec) => sec.toLowerCase().includes(q))
  );
}
