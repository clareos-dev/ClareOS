-- ClareOS: Cloudflare OAuth Separated Storage Permission Profiles & Active Authorization Configurations
-- Stores custom organization permission profiles and per-user/org active scope selections in D1
-- rather than inside Cloudflare Worker plain_text environment bindings.

CREATE TABLE IF NOT EXISTS cloudflare_oauth_permission_profiles (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  slug TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  base_profile_ids_json TEXT NOT NULL DEFAULT '[]',
  selected_groups_json TEXT NOT NULL DEFAULT '[]',
  included_scopes_json TEXT NOT NULL DEFAULT '[]',
  excluded_scopes_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_cf_oauth_perm_profiles_org
  ON cloudflare_oauth_permission_profiles(organization_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS cloudflare_oauth_permission_configs (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  active_profile_ids_json TEXT NOT NULL DEFAULT '["basic_account_management"]',
  custom_profile_ids_json TEXT NOT NULL DEFAULT '[]',
  selected_groups_json TEXT NOT NULL DEFAULT '[]',
  included_scopes_json TEXT NOT NULL DEFAULT '[]',
  excluded_scopes_json TEXT NOT NULL DEFAULT '[]',
  max_authorize_url_length INTEGER NOT NULL DEFAULT 16384 CHECK (max_authorize_url_length BETWEEN 1024 AND 32768),
  resolved_scopes_count INTEGER NOT NULL DEFAULT 0,
  resolved_scope_bytes INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_cf_oauth_perm_configs_org_user
  ON cloudflare_oauth_permission_configs(organization_id, user_id);
