import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Cloud,
  Copy,
  Edit3,
  ExternalLink,
  KeyRound,
  Layers,
  Plus,
  RotateCcw,
  Save,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  Trash2,
  X,
} from 'lucide-react';
import { apiFetch, ApiError } from '../../lib/api';
import type {
  CloudflareBuiltInProfile,
  CloudflareCanonicalScope,
  CloudflareCustomPermissionProfile,
  CloudflarePermissionGroupId,
  CloudflarePermissionRegistryResponse,
  CloudflareScopeAccessCategory,
} from '../../types/api';
import { DocHelpButton } from '../DocsView';
import { Button } from '../ui/Button';
import { Card, MetricCard, SectionCard } from '../ui/Card';
import { ConfirmDialog } from '../ui/ConfirmDialog';
import { FeedbackBanner } from '../ui/FeedbackBanner';
import { FormField, Input, Select, Textarea } from '../ui/FormControls';
import { ModalDialog } from '../ui/ModalDialog';
import { PageHeader } from '../ui/PageHeader';
import { useToast } from '../ui/ToastProvider';

interface CloudflarePermissionsViewProps {
  canManage: boolean;
  onConnectionChanged?: () => Promise<void> | void;
  onOpenAccounts?: () => void;
  onOpenDoc?: (docPath: string, anchor?: string | null) => void;
}

interface DraftPermissionSelection {
  activeProfileIds: string[];
  customProfileIds: string[];
  selectedGroups: CloudflarePermissionGroupId[];
  includedScopes: string[];
  excludedScopes: string[];
  maxAuthorizeUrlLength: number;
}

interface LimitExceededDetails {
  scopeCount?: number;
  scopeBytes?: number;
  maxScopeBytes?: number;
  estimatedAuthorizeUrlLength?: number;
  maxAuthorizeUrlLength?: number;
  suggestedSplitByGroup?: Array<{
    groupId: CloudflarePermissionGroupId;
    groupName: string;
    scopeCount: number;
    scopeBytes: number;
  }>;
}

const ACCESS_CATEGORY_ORDER: Record<CloudflareScopeAccessCategory, number> = {
  read: 0,
  write: 1,
  admin: 2,
};

const ACCESS_CATEGORY_SECTIONS: ReadonlyArray<{
  id: CloudflareScopeAccessCategory;
  label: string;
  description: string;
}> = [
  {
    id: 'read',
    label: 'Read & Inspect',
    description: 'Read-only metadata, content inspection, monitoring, and reporting scopes',
  },
  {
    id: 'write',
    label: 'Write & Execute',
    description: 'Create, update, edit, purge, run, bind, send, and configuration mutation scopes',
  },
  {
    id: 'admin',
    label: 'Admin & Revoke',
    description: 'High-privilege administrative, deletion, and session/token revocation scopes',
  },
];

function classifyAccessCategory(accessType: string): CloudflareScopeAccessCategory {
  const lower = accessType.toLowerCase();
  if (
    lower === 'read' ||
    lower === 'content_read' ||
    lower === 'metadata_read' ||
    lower === 'monitoring' ||
    lower === 'report'
  ) {
    return 'read';
  }
  if (lower === 'admin' || lower === 'revoke') {
    return 'admin';
  }
  return 'write';
}

function resolveEntryAccessCategory(entry: Pick<CloudflareCanonicalScope, 'accessType' | 'accessCategory'>): CloudflareScopeAccessCategory {
  return entry.accessCategory ?? classifyAccessCategory(entry.accessType);
}

function accessCategoryBadgeClasses(category: CloudflareScopeAccessCategory): string {
  if (category === 'read') {
    return 'bg-emerald-500/10 border-emerald-500/25 text-emerald-700 dark:text-emerald-300';
  }
  if (category === 'admin') {
    return 'bg-rose-500/10 border-rose-500/25 text-rose-700 dark:text-rose-300';
  }
  return 'bg-amber-500/10 border-amber-500/25 text-amber-700 dark:text-amber-300';
}

function estimateAuthorizeUrlLengthClient(scopeString: string): number {
  const params = new URLSearchParams({
    client_id: '00000000-0000-0000-0000-000000000000',
    redirect_uri: 'https://app.example.com/api/integrations/cloudflare/callback',
    response_type: 'code',
    scope: scopeString,
    state: 'x'.repeat(43),
    code_challenge: 'y'.repeat(43),
    code_challenge_method: 'S256',
  });
  return `https://dash.cloudflare.com/oauth2/auth?${params.toString()}`.length;
}

export function CloudflarePermissionsView({
  canManage,
  onConnectionChanged,
  onOpenAccounts,
  onOpenDoc,
}: CloudflarePermissionsViewProps) {
  const toast = useToast();
  const [registry, setRegistry] = useState<CloudflarePermissionRegistryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [connecting, setConnecting] = useState(false);

  const [draft, setDraft] = useState<DraftPermissionSelection>({
    activeProfileIds: ['basic_account_management'],
    customProfileIds: [],
    selectedGroups: [],
    includedScopes: [],
    excludedScopes: [],
    maxAuthorizeUrlLength: 16384,
  });

  const [searchQuery, setSearchQuery] = useState('');
  const [accessFilter, setAccessFilter] = useState<string>('all');
  const [expandedGroups, setExpandedGroups] = useState<Set<CloudflarePermissionGroupId>>(
    new Set(['account_identity', 'workers_compute', 'dns_domains'])
  );

  const [feedback, setFeedback] = useState<{
    type: 'success' | 'error' | 'warning' | 'info';
    title?: string;
    message: string;
  } | null>(null);
  const [validationError, setValidationError] = useState<{
    code?: string;
    message: string;
    details?: LimitExceededDetails;
  } | null>(null);
  const [fallbackAuthUrl, setFallbackAuthUrl] = useState<string | null>(null);

  // Custom Profile Create / Edit / Delete modals
  const [profileModalOpen, setProfileModalOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<CloudflareCustomPermissionProfile | null>(null);
  const [profileName, setProfileName] = useState('');
  const [profileDescription, setProfileDescription] = useState('');
  const [profileSaving, setProfileSaving] = useState(false);
  const [deleteProfileTarget, setDeleteProfileTarget] = useState<CloudflareCustomPermissionProfile | null>(null);
  const [deletingProfile, setDeletingProfile] = useState(false);

  const pollTimerRef = useRef<number | null>(null);

  const loadRegistry = useCallback(async () => {
    setLoading(true);
    try {
      const data = await apiFetch<CloudflarePermissionRegistryResponse>(
        '/api/integrations/cloudflare/permissions/registry'
      );
      setRegistry(data);
      setDraft({
        activeProfileIds: [...data.activeConfig.activeProfileIds],
        customProfileIds: [...data.activeConfig.customProfileIds],
        selectedGroups: [...data.activeConfig.selectedGroups],
        includedScopes: [...data.activeConfig.includedScopes],
        excludedScopes: [...data.activeConfig.excludedScopes],
        maxAuthorizeUrlLength: data.activeConfig.maxAuthorizeUrlLength || 16384,
      });
      setValidationError(null);
    } catch (err) {
      setFeedback({
        type: 'error',
        title: 'Unable to load permission registry',
        message: err instanceof Error ? err.message : 'Failed to load Cloudflare OAuth permission registry.',
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadRegistry();
    return () => {
      if (pollTimerRef.current) {
        window.clearInterval(pollTimerRef.current);
      }
    };
  }, [loadRegistry]);

  useEffect(() => {
    const onMessage = async (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      const data = event.data as
        | { type?: string; success?: boolean; message?: string }
        | undefined;
      if (!data) return;
      const isResult = data.type === 'CLOUDFLARE_OAUTH_RESULT';
      const isLegacySuccess = data.type === 'OAUTH_AUTH_SUCCESS';
      const isLegacyError = data.type === 'OAUTH_AUTH_ERROR';
      if (!isResult && !isLegacySuccess && !isLegacyError) return;

      if (pollTimerRef.current) {
        window.clearInterval(pollTimerRef.current);
        pollTimerRef.current = null;
      }
      setConnecting(false);
      setFallbackAuthUrl(null);
      const ok = isResult ? Boolean(data.success) : isLegacySuccess;
      const msg = data.message || (ok ? 'Cloudflare OAuth connected.' : 'Cloudflare OAuth failed.');
      setFeedback({ type: ok ? 'success' : 'error', message: msg });
      if (ok) {
        toast.success(msg);
        await onConnectionChanged?.();
      } else {
        toast.error(msg);
      }
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, [onConnectionChanged, toast]);

  const builtInProfileMap = useMemo(() => {
    const map = new Map<string, CloudflareBuiltInProfile>();
    for (const p of registry?.builtInProfiles ?? []) {
      map.set(p.id, p);
    }
    return map;
  }, [registry]);

  const customProfileMap = useMemo(() => {
    const map = new Map<string, CloudflareCustomPermissionProfile>();
    for (const p of registry?.customProfiles ?? []) {
      map.set(p.id, p);
    }
    return map;
  }, [registry]);

  const scopesByGroup = useMemo(() => {
    const map = new Map<CloudflarePermissionGroupId, CloudflareCanonicalScope[]>();
    for (const g of registry?.groups ?? []) {
      map.set(g.id, []);
    }
    for (const entry of registry?.scopes ?? []) {
      const list = map.get(entry.groupId);
      if (list) list.push(entry);
    }
    return map;
  }, [registry]);

  // Scopes contributed purely by profiles & groups (before manual include/exclude overrides)
  const sourceScopesSet = useMemo(() => {
    const set = new Set<string>();
    for (const profileId of draft.activeProfileIds) {
      const prof = builtInProfileMap.get(profileId);
      if (prof) {
        for (const s of prof.scopes) set.add(s);
      }
    }
    for (const customId of draft.customProfileIds) {
      const prof = customProfileMap.get(customId);
      if (prof) {
        for (const s of prof.resolvedScopes) set.add(s);
      }
    }
    for (const groupId of draft.selectedGroups) {
      const entries = scopesByGroup.get(groupId) ?? [];
      for (const entry of entries) set.add(entry.scope);
    }
    return set;
  }, [draft.activeProfileIds, draft.customProfileIds, draft.selectedGroups, builtInProfileMap, customProfileMap, scopesByGroup]);

  const selectedScopeSet = useMemo(() => {
    const set = new Set<string>(sourceScopesSet);
    for (const s of draft.includedScopes) set.add(s);
    for (const s of draft.excludedScopes) set.delete(s);
    return set;
  }, [sourceScopesSet, draft.includedScopes, draft.excludedScopes]);

  const scopeLookupMap = useMemo(() => {
    const map = new Map<string, CloudflareCanonicalScope>();
    for (const entry of registry?.scopes ?? []) {
      map.set(entry.scope, entry);
    }
    return map;
  }, [registry]);

  const effectiveScopes = useMemo(
    () =>
      Array.from(selectedScopeSet).sort((a, b) => {
        const entryA = scopeLookupMap.get(a);
        const entryB = scopeLookupMap.get(b);
        const catA = entryA ? ACCESS_CATEGORY_ORDER[resolveEntryAccessCategory(entryA)] : 1;
        const catB = entryB ? ACCESS_CATEGORY_ORDER[resolveEntryAccessCategory(entryB)] : 1;
        if (catA !== catB) return catA - catB;
        return a.localeCompare(b);
      }),
    [selectedScopeSet, scopeLookupMap]
  );

  const effectiveScopeString = useMemo(() => effectiveScopes.join(' '), [effectiveScopes]);

  const effectiveScopeBytes = useMemo(
    () => new TextEncoder().encode(effectiveScopeString).length,
    [effectiveScopeString]
  );

  const estimatedAuthorizeUrlLength = useMemo(
    () => estimateAuthorizeUrlLengthClient(effectiveScopeString),
    [effectiveScopeString]
  );

  const totalCategoryCounts = useMemo(() => {
    let read = 0;
    let write = 0;
    let admin = 0;
    for (const entry of registry?.scopes ?? []) {
      const cat = resolveEntryAccessCategory(entry);
      if (cat === 'read') read += 1;
      else if (cat === 'admin') admin += 1;
      else write += 1;
    }
    return { read, write, admin };
  }, [registry]);

  const accessMix = useMemo(() => {
    let read = 0;
    let write = 0;
    let admin = 0;
    for (const entry of registry?.scopes ?? []) {
      if (!selectedScopeSet.has(entry.scope)) continue;
      const cat = resolveEntryAccessCategory(entry);
      if (cat === 'read') read += 1;
      else if (cat === 'admin') admin += 1;
      else write += 1;
    }
    return { read, write, admin };
  }, [registry, selectedScopeSet]);

  const groupMetrics = useMemo(() => {
    const map = new Map<
      CloudflarePermissionGroupId,
      { total: number; selected: number; read: number; write: number; admin: number; bytes: number }
    >();
    for (const group of registry?.groups ?? []) {
      const entries = scopesByGroup.get(group.id) ?? [];
      const selectedEntries = entries.filter((e) => selectedScopeSet.has(e.scope));
      let read = 0;
      let write = 0;
      let admin = 0;
      for (const e of selectedEntries) {
        const cat = resolveEntryAccessCategory(e);
        if (cat === 'read') read += 1;
        else if (cat === 'admin') admin += 1;
        else write += 1;
      }
      map.set(group.id, {
        total: entries.length,
        selected: selectedEntries.length,
        read,
        write,
        admin,
        bytes: new TextEncoder().encode(selectedEntries.map((e) => e.scope).join(' ')).length,
      });
    }
    return map;
  }, [registry, scopesByGroup, selectedScopeSet]);

  const distinctAccessTypes = useMemo(() => {
    const set = new Set<string>();
    for (const entry of registry?.scopes ?? []) {
      set.add(entry.accessType);
    }
    return Array.from(set).sort();
  }, [registry]);

  const filteredScopesByGroup = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const map = new Map<CloudflarePermissionGroupId, CloudflareCanonicalScope[]>();

    for (const group of registry?.groups ?? []) {
      const entries = scopesByGroup.get(group.id) ?? [];
      const matching = entries
        .filter((entry) => {
          if (accessFilter !== 'all') {
            if (accessFilter === 'cat:read' || accessFilter === 'cat:write' || accessFilter === 'cat:admin') {
              const cat = resolveEntryAccessCategory(entry);
              if (`cat:${cat}` !== accessFilter) return false;
            } else if (entry.accessType !== accessFilter) {
              return false;
            }
          }
          if (!q) return true;
          return (
            entry.scope.toLowerCase().includes(q) ||
            entry.service.toLowerCase().includes(q) ||
            (entry.secondaryServices || []).some((s) => s.toLowerCase().includes(q)) ||
            entry.group.toLowerCase().includes(q) ||
            entry.description.toLowerCase().includes(q) ||
            entry.accessType.toLowerCase().includes(q)
          );
        })
        .sort((a, b) => {
          const catDiff =
            ACCESS_CATEGORY_ORDER[resolveEntryAccessCategory(a)] -
            ACCESS_CATEGORY_ORDER[resolveEntryAccessCategory(b)];
          if (catDiff !== 0) return catDiff;
          return a.scope.localeCompare(b.scope);
        });
      map.set(group.id, matching);
    }
    return map;
  }, [registry, scopesByGroup, searchQuery, accessFilter]);

  const totalVisibleScopes = useMemo(() => {
    let count = 0;
    for (const list of filteredScopesByGroup.values()) count += list.length;
    return count;
  }, [filteredScopesByGroup]);

  const hasUnsavedChanges = useMemo(() => {
    if (!registry) return false;
    const saved = registry.activeConfig;
    const eq = (a: string[], b: string[]) =>
      a.length === b.length && [...a].sort().join('\0') === [...b].sort().join('\0');
    return (
      !eq(draft.activeProfileIds, saved.activeProfileIds) ||
      !eq(draft.customProfileIds, saved.customProfileIds) ||
      !eq(draft.selectedGroups, saved.selectedGroups) ||
      !eq(draft.includedScopes, saved.includedScopes) ||
      !eq(draft.excludedScopes, saved.excludedScopes) ||
      draft.maxAuthorizeUrlLength !== saved.maxAuthorizeUrlLength
    );
  }, [draft, registry]);

  const validatePreviewWithServer = useCallback(async (nextDraft: DraftPermissionSelection) => {
    try {
      await apiFetch('/api/integrations/cloudflare/permissions/preview', {
        method: 'POST',
        body: JSON.stringify({
          activeProfileIds: nextDraft.activeProfileIds,
          customProfileIds: nextDraft.customProfileIds,
          selectedGroups: nextDraft.selectedGroups,
          includedScopes: nextDraft.includedScopes,
          excludedScopes: nextDraft.excludedScopes,
          maxAuthorizeUrlLength: nextDraft.maxAuthorizeUrlLength,
          fallbackToDefaultProfile: false,
          allowEmpty: false,
        }),
      });
      setValidationError(null);
      return true;
    } catch (err) {
      if (err instanceof ApiError) {
        const body = err.data as { code?: string; error?: string; details?: LimitExceededDetails } | null;
        setValidationError({
          code: body?.code,
          message: err.message,
          details: body?.details,
        });
      } else {
        setValidationError({
          message: err instanceof Error ? err.message : 'Scope validation failed.',
        });
      }
      return false;
    }
  }, []);

  // Debounced server preview validation whenever draft updates
  useEffect(() => {
    if (!registry) return;
    const timer = window.setTimeout(() => {
      void validatePreviewWithServer(draft);
    }, 180);
    return () => window.clearTimeout(timer);
  }, [draft, registry, validatePreviewWithServer]);

  const toggleBuiltInProfile = (profile: CloudflareBuiltInProfile) => {
    if (!canManage) return;
    setDraft((prev) => {
      const exists = prev.activeProfileIds.includes(profile.id);
      const nextProfiles = exists
        ? prev.activeProfileIds.filter((id) => id !== profile.id)
        : [...prev.activeProfileIds, profile.id];

      const profileScopeSet = new Set(profile.scopes);
      const nextExcluded = exists
        ? prev.excludedScopes
        : prev.excludedScopes.filter((s) => !profileScopeSet.has(s));

      return {
        ...prev,
        activeProfileIds: nextProfiles,
        excludedScopes: nextExcluded,
      };
    });
  };

  const applySingleBuiltInProfile = (profile: CloudflareBuiltInProfile) => {
    if (!canManage) return;
    setDraft((prev) => ({
      ...prev,
      activeProfileIds: [profile.id],
      customProfileIds: [],
      selectedGroups: [],
      includedScopes: [],
      excludedScopes: [],
    }));
  };

  const toggleCustomProfile = (profile: CloudflareCustomPermissionProfile) => {
    if (!canManage) return;
    setDraft((prev) => {
      const exists = prev.customProfileIds.includes(profile.id);
      const nextCustom = exists
        ? prev.customProfileIds.filter((id) => id !== profile.id)
        : [...prev.customProfileIds, profile.id];

      const profScopes = new Set(profile.resolvedScopes);
      const nextExcluded = exists
        ? prev.excludedScopes
        : prev.excludedScopes.filter((s) => !profScopes.has(s));

      return {
        ...prev,
        customProfileIds: nextCustom,
        excludedScopes: nextExcluded,
      };
    });
  };

  const toggleGroupAll = (groupId: CloudflarePermissionGroupId) => {
    if (!canManage) return;
    const groupEntries = scopesByGroup.get(groupId) ?? [];
    const groupScopes = new Set(groupEntries.map((e) => e.scope));
    const allSelected = groupEntries.length > 0 && groupEntries.every((e) => selectedScopeSet.has(e.scope));

    setDraft((prev) => {
      if (allSelected) {
        // Compute scopes still inherited from active built-in or custom profiles
        const profileInherited = new Set<string>();
        for (const pid of prev.activeProfileIds) {
          for (const s of builtInProfileMap.get(pid)?.scopes ?? []) {
            if (groupScopes.has(s)) profileInherited.add(s);
          }
        }
        for (const cid of prev.customProfileIds) {
          for (const s of customProfileMap.get(cid)?.resolvedScopes ?? []) {
            if (groupScopes.has(s)) profileInherited.add(s);
          }
        }
        return {
          ...prev,
          selectedGroups: prev.selectedGroups.filter((g) => g !== groupId),
          includedScopes: prev.includedScopes.filter((s) => !groupScopes.has(s)),
          excludedScopes: Array.from(new Set([...prev.excludedScopes, ...profileInherited])),
        };
      }

      return {
        ...prev,
        selectedGroups: Array.from(new Set([...prev.selectedGroups, groupId])),
        excludedScopes: prev.excludedScopes.filter((s) => !groupScopes.has(s)),
      };
    });
  };

  const toggleSingleScope = (scopeId: string) => {
    if (!canManage) return;
    const currentlySelected = selectedScopeSet.has(scopeId);
    const comesFromSources = sourceScopesSet.has(scopeId);

    setDraft((prev) => {
      if (currentlySelected) {
        return {
          ...prev,
          includedScopes: prev.includedScopes.filter((s) => s !== scopeId),
          excludedScopes: comesFromSources
            ? Array.from(new Set([...prev.excludedScopes, scopeId]))
            : prev.excludedScopes,
        };
      }

      return {
        ...prev,
        excludedScopes: prev.excludedScopes.filter((s) => s !== scopeId),
        includedScopes: comesFromSources
          ? prev.includedScopes
          : Array.from(new Set([...prev.includedScopes, scopeId])),
      };
    });
  };

  const handleSelectVisible = () => {
    if (!canManage) return;
    const visibleScopes: string[] = [];
    for (const list of filteredScopesByGroup.values()) {
      for (const entry of list) visibleScopes.push(entry.scope);
    }
    if (visibleScopes.length === 0) return;

    const visibleSet = new Set(visibleScopes);
    setDraft((prev) => ({
      ...prev,
      excludedScopes: prev.excludedScopes.filter((s) => !visibleSet.has(s)),
      includedScopes: Array.from(
        new Set([
          ...prev.includedScopes,
          ...visibleScopes.filter((s) => !sourceScopesSet.has(s)),
        ])
      ),
    }));
  };

  const handleClearAll = () => {
    if (!canManage) return;
    setDraft((prev) => ({
      ...prev,
      activeProfileIds: [],
      customProfileIds: [],
      selectedGroups: [],
      includedScopes: [],
      excludedScopes: [],
    }));
  };

  const handleResetDefault = () => {
    if (!canManage || !registry) return;
    setDraft({
      activeProfileIds: [registry.activeConfig.defaultProfileId || 'basic_account_management'],
      customProfileIds: [],
      selectedGroups: [],
      includedScopes: [],
      excludedScopes: [],
      maxAuthorizeUrlLength: 16384,
    });
  };

  const handleSaveConfig = async () => {
    if (!canManage) return;
    setSaving(true);
    setFeedback(null);
    try {
      const res = await apiFetch<{
        activeConfig: CloudflarePermissionRegistryResponse['activeConfig'];
        resolution: CloudflarePermissionRegistryResponse['resolution'];
      }>('/api/integrations/cloudflare/permissions/config', {
        method: 'PUT',
        body: JSON.stringify(draft),
      });
      toast.success(`Saved Cloudflare OAuth permissions (${res.resolution.scopeCount} scopes).`);
      setFeedback({
        type: 'success',
        message: `Active OAuth permission configuration saved (${res.resolution.scopeCount} canonical scopes, ${res.resolution.scopeBytes} bytes).`,
      });
      await loadRegistry();
      await onConnectionChanged?.();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to save permission configuration.';
      setFeedback({ type: 'error', title: 'Could not save permissions', message: msg });
      toast.error(msg);
    } finally {
      setSaving(false);
    }
  };

  const handleConnectWithSelection = async () => {
    if (!canManage) return;
    setConnecting(true);
    setFeedback(null);
    setFallbackAuthUrl(null);
    try {
      const res = await apiFetch<{
        url: string;
        redirectUri: string;
        scopes: string;
        scopeCount: number;
      }>('/api/integrations/cloudflare/connect', {
        method: 'POST',
        body: JSON.stringify({
          mode: 'json',
          profiles: draft.activeProfileIds,
          customProfileIds: draft.customProfileIds,
          groups: draft.selectedGroups,
          scopes: draft.includedScopes,
          excludedScopes: draft.excludedScopes,
        }),
      });

      const popup = window.open(
        res.url,
        'clareos_cloudflare_oauth',
        'width=640,height=760,menubar=no,toolbar=no'
      );
      if (!popup) {
        setConnecting(false);
        setFallbackAuthUrl(res.url);
        setFeedback({
          type: 'info',
          message: `Popup was blocked. Continue to Cloudflare with ${res.scopeCount} authorized scope(s).`,
        });
        return;
      }

      setFeedback({
        type: 'info',
        message: `Waiting for Cloudflare consent approval (${res.scopeCount} scopes requested)...`,
      });

      if (pollTimerRef.current) window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = window.setInterval(() => {
        if (popup.closed) {
          if (pollTimerRef.current) {
            window.clearInterval(pollTimerRef.current);
            pollTimerRef.current = null;
          }
          setConnecting(false);
          onConnectionChanged?.();
        }
      }, 600);
    } catch (err) {
      setConnecting(false);
      const msg = err instanceof Error ? err.message : 'Failed to initiate Cloudflare OAuth authorization.';
      setFeedback({ type: 'error', message: msg });
      toast.error(msg);
    }
  };

  const openCreateProfileModal = () => {
    setEditingProfile(null);
    setProfileName('');
    setProfileDescription('');
    setProfileModalOpen(true);
  };

  const openEditProfileModal = (profile: CloudflareCustomPermissionProfile) => {
    setEditingProfile(profile);
    setProfileName(profile.name);
    setProfileDescription(profile.description);
    setProfileModalOpen(true);
  };

  const handleSaveCustomProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canManage || !profileName.trim()) return;
    setProfileSaving(true);
    try {
      if (editingProfile) {
        await apiFetch(`/api/integrations/cloudflare/permissions/profiles/${editingProfile.id}`, {
          method: 'PATCH',
          body: JSON.stringify({
            name: profileName.trim(),
            description: profileDescription.trim(),
            baseProfileIds: draft.activeProfileIds,
            selectedGroups: draft.selectedGroups,
            includedScopes: Array.from(
              new Set([
                ...draft.includedScopes,
                ...draft.customProfileIds.flatMap((cid) => customProfileMap.get(cid)?.resolvedScopes ?? []),
              ])
            ),
            excludedScopes: draft.excludedScopes,
          }),
        });
        toast.success(`Updated custom permission profile "${profileName.trim()}".`);
      } else {
        const res = await apiFetch<{ profile: CloudflareCustomPermissionProfile }>(
          '/api/integrations/cloudflare/permissions/profiles',
          {
            method: 'POST',
            body: JSON.stringify({
              name: profileName.trim(),
              description: profileDescription.trim(),
              baseProfileIds: draft.activeProfileIds,
              selectedGroups: draft.selectedGroups,
              includedScopes: Array.from(
                new Set([
                  ...draft.includedScopes,
                  ...draft.customProfileIds.flatMap((cid) => customProfileMap.get(cid)?.resolvedScopes ?? []),
                ])
              ),
              excludedScopes: draft.excludedScopes,
            }),
          }
        );
        toast.success(`Saved custom profile "${res.profile.name}" (${res.profile.resolvedScopeCount} scopes).`);
      }
      setProfileModalOpen(false);
      await loadRegistry();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save custom permission profile.');
    } finally {
      setProfileSaving(false);
    }
  };

  const executeDeleteCustomProfile = async () => {
    if (!deleteProfileTarget) return;
    setDeletingProfile(true);
    try {
      await apiFetch(`/api/integrations/cloudflare/permissions/profiles/${deleteProfileTarget.id}`, {
        method: 'DELETE',
      });
      toast.success(`Deleted custom profile "${deleteProfileTarget.name}".`);
      setDeleteProfileTarget(null);
      await loadRegistry();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to delete custom permission profile.');
    } finally {
      setDeletingProfile(false);
    }
  };

  const toggleGroupExpand = (groupId: CloudflarePermissionGroupId) => {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(groupId)) next.delete(groupId);
      else next.add(groupId);
      return next;
    });
  };

  const expandAllGroups = () => {
    setExpandedGroups(new Set((registry?.groups ?? []).map((g) => g.id)));
  };

  const collapseAllGroups = () => {
    setExpandedGroups(new Set());
  };

  if (loading && !registry) {
    return (
      <div className="space-y-6">
        <PageHeader
          eyebrow="Control Plane"
          title="Cloudflare OAuth Permission Manager"
          description="Loading canonical 384-scope Cloudflare OAuth registry..."
        />
        <Card padding="lg" className="text-xs text-zinc-500 dark:text-zinc-400">
          Loading canonical Cloudflare permission groups and profiles...
        </Card>
      </div>
    );
  }

  const maxScopeBytesLimit = registry?.resolution.maxScopeBytes ?? 16384;
  const budgetWarning =
    estimatedAuthorizeUrlLength > draft.maxAuthorizeUrlLength || effectiveScopeBytes > maxScopeBytesLimit;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Control Plane · OAuth Governance"
        title="Cloudflare OAuth Permission Manager"
        description="Configure canonical Cloudflare OAuth 2.0 scopes across all 10 product groups, combine built-in or organization profiles, and validate payload limits before authorizing."
        actions={
          <>
            <DocHelpButton
              label="OAuth Architecture"
              onClick={onOpenDoc ? () => onOpenDoc('architecture/cloudflare-oauth-architecture.md') : undefined}
            />
            {onOpenAccounts && (
              <Button variant="outline" size="md" onClick={onOpenAccounts}>
                <Cloud className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Cloudflare Accounts</span>
              </Button>
            )}
            {canManage && (
              <>
                <Button
                  variant="outline"
                  size="md"
                  disabled={saving || Boolean(validationError)}
                  loading={saving}
                  onClick={handleSaveConfig}
                >
                  <Save className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{hasUnsavedChanges ? 'Save Configuration' : 'Saved'}</span>
                </Button>
                <Button
                  variant="primary"
                  size="md"
                  disabled={connecting || Boolean(validationError) || effectiveScopes.length === 0}
                  loading={connecting}
                  onClick={handleConnectWithSelection}
                >
                  <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Connect Cloudflare ({effectiveScopes.length})</span>
                </Button>
              </>
            )}
          </>
        }
      />

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          label="Selected Canonical Scopes"
          value={`${effectiveScopes.length} / ${registry?.totalCanonicalScopes ?? 384}`}
          variant={effectiveScopes.length === 0 ? 'rose' : 'orange'}
          icon={KeyRound}
          hint={`${effectiveScopeBytes.toLocaleString()} bytes serialized`}
        />
        <MetricCard
          label="Authorize URL Budget"
          value={`${estimatedAuthorizeUrlLength.toLocaleString()} ch`}
          variant={budgetWarning ? 'rose' : estimatedAuthorizeUrlLength > draft.maxAuthorizeUrlLength * 0.8 ? 'amber' : 'emerald'}
          icon={ShieldCheck}
          hint={`Limit: ${draft.maxAuthorizeUrlLength.toLocaleString()} chars`}
        />
        <MetricCard
          label="Active Combined Profiles"
          value={draft.activeProfileIds.length + draft.customProfileIds.length}
          variant="indigo"
          icon={Layers}
          hint={
            draft.activeProfileIds.length > 0
              ? draft.activeProfileIds.join(', ')
              : 'Custom / group selection'
          }
        />
        <MetricCard
          label="Access Mix (R / W / A)"
          value={`${accessMix.read} / ${accessMix.write} / ${accessMix.admin}`}
          variant="neutral"
          icon={SlidersHorizontal}
          hint={`${accessMix.admin} admin/destructive scope(s)`}
        />
      </div>

      {feedback && (
        <FeedbackBanner
          variant={feedback.type}
          title={feedback.title}
          message={feedback.message}
          onDismiss={() => setFeedback(null)}
        />
      )}

      {fallbackAuthUrl && (
        <Card variant="compact" padding="sm" className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs text-zinc-700 dark:text-zinc-300">
            Browser popup blocked — continue authorization directly with Cloudflare:
          </span>
          <Button variant="primary" size="sm" onClick={() => window.location.assign(fallbackAuthUrl)}>
            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Continue to Cloudflare</span>
          </Button>
        </Card>
      )}

      {validationError && (
        <FeedbackBanner
          variant="error"
          title={validationError.code ? `Validation Blocked (${validationError.code})` : 'Validation Blocked'}
          message={validationError.message}
        />
      )}

      {validationError?.details?.suggestedSplitByGroup && validationError.details.suggestedSplitByGroup.length > 0 && (
        <Card variant="compact" padding="sm" className="space-y-2 border-rose-300/80 dark:border-rose-800/70">
          <div className="flex items-center gap-2 text-xs font-semibold text-rose-800 dark:text-rose-200">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Suggested Split by Functional Group (or increase Max Authorize URL Length up to 32,768 chars)</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 text-[11px]">
            {validationError.details.suggestedSplitByGroup.map((split) => (
              <div
                key={split.groupId}
                className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-2"
              >
                <span className="font-medium text-zinc-800 dark:text-zinc-200 truncate">{split.groupName}</span>
                <span className="font-mono text-zinc-500 dark:text-zinc-400 shrink-0">
                  {split.scopeCount} · {split.scopeBytes}B
                </span>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Reusable Profiles & Multi-Profile Combining */}
      <SectionCard
        title="Reusable Permission Profiles (Multi-Profile Combining)"
        description="Toggle multiple built-in or organization profiles simultaneously. ClareOS automatically merges, deduplicates, and validates against the 384-scope registry."
        icon={Layers}
        actions={
          canManage ? (
            <Button variant="outline" size="sm" onClick={openCreateProfileModal}>
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Save Selection as Custom Profile</span>
            </Button>
          ) : undefined
        }
      >
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {(registry?.builtInProfiles ?? []).map((profile) => {
              const selected = draft.activeProfileIds.includes(profile.id);
              return (
                <div
                  key={profile.id}
                  className={`rounded-xl border p-3.5 transition-colors flex flex-col justify-between gap-3 ${
                    selected
                      ? 'border-orange-400 dark:border-orange-500/60 bg-orange-50/45 dark:bg-orange-500/10'
                      : 'border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950/60'
                  }`}
                >
                  <div className="space-y-1.5">
                    <div className="flex items-start justify-between gap-2">
                      <button
                        type="button"
                        disabled={!canManage}
                        onClick={() => toggleBuiltInProfile(profile)}
                        className="flex items-center gap-2 text-left min-w-0 flex-1 disabled:cursor-default"
                      >
                        <span
                          className={`w-4 h-4 rounded border flex items-center justify-center shrink-0 ${
                            selected
                              ? 'bg-orange-600 border-orange-600 text-white'
                              : 'border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-900'
                          }`}
                        >
                          {selected && <Check className="w-3 h-3" />}
                        </span>
                        <span className="text-xs font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                          {profile.name}
                        </span>
                      </button>
                      <span className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400 shrink-0 tabular-nums">
                        {profile.scopeCount} · {profile.scopeBytes}B
                      </span>
                    </div>
                    <p className="text-[11px] text-zinc-600 dark:text-zinc-300 leading-relaxed">
                      {profile.description}
                    </p>
                  </div>
                  <div className="flex items-center justify-between gap-2 pt-2 border-t border-zinc-200/70 dark:border-zinc-800/80 text-[11px]">
                    <span className="text-zinc-500 dark:text-zinc-400 truncate">{profile.recommendedFor}</span>
                    {canManage && (
                      <button
                        type="button"
                        onClick={() => applySingleBuiltInProfile(profile)}
                        className="text-orange-600 dark:text-orange-400 hover:underline font-medium shrink-0"
                      >
                        Use Only
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Custom Organization Profiles */}
          <div className="pt-4 border-t border-zinc-200/80 dark:border-zinc-800 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                Organization Custom Profiles ({registry?.customProfiles.length ?? 0})
              </div>
              <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
                Stored in D1 (never serialized into Worker plain_text bindings)
              </span>
            </div>

            {!registry || registry.customProfiles.length === 0 ? (
              <div className="px-3.5 py-3 rounded-lg border border-dashed border-zinc-300 dark:border-zinc-800 text-xs text-zinc-500 dark:text-zinc-400">
                No custom organization profiles saved yet. Combine scopes below and click{' '}
                <span className="font-medium text-zinc-800 dark:text-zinc-200">
                  Save Selection as Custom Profile
                </span>
                .
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {registry.customProfiles.map((cp) => {
                  const selected = draft.customProfileIds.includes(cp.id);
                  return (
                    <div
                      key={cp.id}
                      className={`rounded-xl border p-3 flex items-start justify-between gap-3 ${
                        selected
                          ? 'border-orange-400 dark:border-orange-500/60 bg-orange-50/45 dark:bg-orange-500/10'
                          : 'border-zinc-200 dark:border-zinc-800 bg-zinc-50/60 dark:bg-zinc-950/60'
                      }`}
                    >
                      <button
                        type="button"
                        disabled={!canManage}
                        onClick={() => toggleCustomProfile(cp)}
                        className="flex items-start gap-2.5 text-left min-w-0 flex-1 disabled:cursor-default"
                      >
                        <span
                          className={`mt-0.5 w-4 h-4 rounded border flex items-center justify-center shrink-0 ${
                            selected
                              ? 'bg-orange-600 border-orange-600 text-white'
                              : 'border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-900'
                          }`}
                        >
                          {selected && <Check className="w-3 h-3" />}
                        </span>
                        <div className="min-w-0 space-y-0.5">
                          <div className="text-xs font-semibold text-zinc-950 dark:text-zinc-50 truncate">
                            {cp.name}
                          </div>
                          {cp.description && (
                            <p className="text-[11px] text-zinc-500 dark:text-zinc-400 line-clamp-2">
                              {cp.description}
                            </p>
                          )}
                          <div className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400">
                            {cp.resolvedScopeCount} scopes · {cp.resolvedScopeBytes} bytes
                          </div>
                        </div>
                      </button>

                      {canManage && (
                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            type="button"
                            onClick={() => openEditProfileModal(cp)}
                            aria-label={`Edit custom profile ${cp.name}`}
                            className="p-1.5 rounded-md text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-200/70 dark:hover:bg-zinc-800"
                          >
                            <Edit3 className="w-3.5 h-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => setDeleteProfileTarget(cp)}
                            aria-label={`Delete custom profile ${cp.name}`}
                            className="p-1.5 rounded-md text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </SectionCard>

      {/* Search, Access Filter & Bulk Controls */}
      <Card variant="neutral" padding="sm" className="space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search
              className="w-4 h-4 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <Input
              type="text"
              aria-label="Search canonical Cloudflare scopes"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search scope identifier (e.g. workers-scripts.edit), product, or description..."
              className="pl-9 pr-8"
            />
            {searchQuery && (
              <button
                type="button"
                aria-label="Clear scope search"
                onClick={() => setSearchQuery('')}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <Select
            aria-label="Filter by access operation"
            value={accessFilter}
            onChange={(e) => setAccessFilter(e.target.value)}
            className="w-full sm:w-auto sm:min-w-[170px]"
          >
            <option value="all">All Access Categories</option>
            <option value="cat:read">Category: Read & Inspect ({totalCategoryCounts.read})</option>
            <option value="cat:write">Category: Write & Execute ({totalCategoryCounts.write})</option>
            <option value="cat:admin">Category: Admin & Revoke ({totalCategoryCounts.admin})</option>
            {distinctAccessTypes.map((t) => (
              <option key={t} value={t}>
                Operation: {t}
              </option>
            ))}
          </Select>

          <Select
            aria-label="Maximum authorize URL length"
            value={String(draft.maxAuthorizeUrlLength)}
            disabled={!canManage}
            onChange={(e) =>
              setDraft((prev) => ({
                ...prev,
                maxAuthorizeUrlLength: Number(e.target.value) || 16384,
              }))
            }
            className="w-full sm:w-auto sm:min-w-[190px]"
          >
            <option value="8192">Max URL: 8,192 chars (Conservative)</option>
            <option value="16384">Max URL: 16,384 chars (Standard)</option>
            <option value="32768">Max URL: 32,768 chars (All 384 Scopes)</option>
          </Select>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-zinc-200/70 dark:border-zinc-800/80 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-zinc-500 dark:text-zinc-400 font-mono tabular-nums mr-1">
              Showing {totalVisibleScopes} of {registry?.totalCanonicalScopes ?? 384}
            </span>
            <div className="inline-flex rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 p-0.5">
              {[
                { key: 'all', label: `All (${registry?.totalCanonicalScopes ?? 384})` },
                { key: 'cat:read', label: `Read (${totalCategoryCounts.read})` },
                { key: 'cat:write', label: `Write (${totalCategoryCounts.write})` },
                { key: 'cat:admin', label: `Admin (${totalCategoryCounts.admin})` },
              ].map((tab) => {
                const active = accessFilter === tab.key;
                return (
                  <button
                    key={tab.key}
                    type="button"
                    onClick={() => setAccessFilter(tab.key)}
                    className={`px-2 py-1 rounded-md text-[11px] font-medium transition-colors ${
                      active
                        ? 'bg-zinc-900 text-white dark:bg-zinc-100 dark:text-zinc-900'
                        : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100'
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="ghost" size="xs" onClick={expandAllGroups}>
              Expand All
            </Button>
            <Button variant="ghost" size="xs" onClick={collapseAllGroups}>
              Collapse All
            </Button>
            {canManage && (
              <>
                <Button variant="outline" size="xs" onClick={handleSelectVisible}>
                  <CheckSquare className="w-3 h-3" aria-hidden="true" />
                  <span>Select Visible ({totalVisibleScopes})</span>
                </Button>
                <Button variant="outline" size="xs" onClick={handleClearAll}>
                  <Square className="w-3 h-3" aria-hidden="true" />
                  <span>Clear All</span>
                </Button>
                <Button variant="outline" size="xs" onClick={handleResetDefault}>
                  <RotateCcw className="w-3 h-3" aria-hidden="true" />
                  <span>Reset Default</span>
                </Button>
              </>
            )}
          </div>
        </div>
      </Card>

      {/* 10 Functional Group Cards */}
      <div className="space-y-3">
        {(registry?.groups ?? []).map((group) => {
          const visibleScopes = filteredScopesByGroup.get(group.id) ?? [];
          const metrics = groupMetrics.get(group.id) ?? {
            total: group.totalCount,
            selected: group.selectedCount,
            read: group.readCount,
            write: group.writeCount,
            admin: group.adminCount,
            bytes: group.scopeBytes,
          };
          const isExpanded = expandedGroups.has(group.id) || Boolean(searchQuery.trim());
          const allGroupSelected = metrics.total > 0 && metrics.selected === metrics.total;

          if ((searchQuery.trim() || accessFilter !== 'all') && visibleScopes.length === 0) {
            return null;
          }

          return (
            <Card key={group.id} variant="neutral" padding="none" className="overflow-hidden">
              <div className="px-4 py-3.5 flex flex-wrap items-center justify-between gap-3 bg-zinc-50/70 dark:bg-zinc-950/60">
                <button
                  type="button"
                  onClick={() => toggleGroupExpand(group.id)}
                  className="flex items-start gap-2.5 text-left min-w-0 flex-1"
                >
                  {isExpanded ? (
                    <ChevronDown className="w-4 h-4 text-zinc-500 mt-0.5 shrink-0" aria-hidden="true" />
                  ) : (
                    <ChevronRight className="w-4 h-4 text-zinc-500 mt-0.5 shrink-0" aria-hidden="true" />
                  )}
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-zinc-950 dark:text-zinc-50">
                        {group.name}
                      </span>
                      <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-white dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 text-zinc-700 dark:text-zinc-300 tabular-nums">
                        {metrics.selected} / {metrics.total}
                      </span>
                    </div>
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-relaxed">
                      {group.description}
                    </p>
                  </div>
                </button>

                <div className="flex flex-wrap items-center gap-2 shrink-0 text-[11px]">
                  <span className="font-mono text-zinc-500 dark:text-zinc-400 tabular-nums">
                    R:{metrics.read} · W:{metrics.write} · A:{metrics.admin}
                  </span>
                  {canManage && (
                    <Button
                      variant={allGroupSelected ? 'secondary' : 'outline'}
                      size="xs"
                      onClick={() => toggleGroupAll(group.id)}
                    >
                      {allGroupSelected ? 'Deselect Group' : 'Select Group'}
                    </Button>
                  )}
                </div>
              </div>

              {isExpanded && (
                <div className="border-t border-zinc-200/80 dark:border-zinc-800">
                  {ACCESS_CATEGORY_SECTIONS.map((section) => {
                    const sectionScopes = visibleScopes.filter(
                      (entry) => resolveEntryAccessCategory(entry) === section.id
                    );
                    if (sectionScopes.length === 0) return null;
                    const sectionSelectedCount = sectionScopes.filter((e) =>
                      selectedScopeSet.has(e.scope)
                    ).length;

                    return (
                      <div key={section.id} className="border-b last:border-b-0 border-zinc-200/70 dark:border-zinc-800">
                        <div className="px-4 py-2 bg-zinc-100/70 dark:bg-zinc-900/70 border-b border-zinc-200/70 dark:border-zinc-800 flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span
                              className={`px-1.5 py-0.5 rounded border text-[10px] font-mono uppercase ${accessCategoryBadgeClasses(section.id)}`}
                            >
                              {section.id}
                            </span>
                            <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                              {section.label}
                            </span>
                            <span className="text-[11px] text-zinc-500 dark:text-zinc-400 hidden sm:inline">
                              — {section.description}
                            </span>
                          </div>
                          <span className="font-mono text-[11px] text-zinc-600 dark:text-zinc-300 tabular-nums">
                            {sectionSelectedCount} / {sectionScopes.length}
                          </span>
                        </div>

                        <div className="divide-y divide-zinc-100 dark:divide-zinc-800/70">
                          {sectionScopes.map((entry) => {
                            const checked = selectedScopeSet.has(entry.scope);
                            const category = resolveEntryAccessCategory(entry);
                            return (
                              <label
                                key={entry.scope}
                                className={`px-4 py-2.5 flex items-start gap-3 transition-colors ${
                                  checked ? 'bg-orange-50/35 dark:bg-orange-500/5' : 'hover:bg-zinc-50/70 dark:hover:bg-zinc-900/50'
                                } ${canManage ? 'cursor-pointer' : 'cursor-default'}`}
                              >
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  disabled={!canManage}
                                  onChange={() => toggleSingleScope(entry.scope)}
                                  className="mt-0.5 shrink-0 accent-orange-600"
                                />
                                <div className="flex-1 min-w-0 space-y-1">
                                  <div className="flex flex-wrap items-center gap-2">
                                    <code className="font-mono text-xs font-medium text-zinc-950 dark:text-zinc-100">
                                      {entry.scope}
                                    </code>
                                    <span className="px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 text-[10px] font-medium text-zinc-700 dark:text-zinc-300">
                                      {entry.service}
                                    </span>
                                    <span
                                      className={`px-1.5 py-0.5 rounded border text-[10px] font-mono uppercase ${accessCategoryBadgeClasses(category)}`}
                                    >
                                      {entry.accessType}
                                    </span>
                                  </div>
                                  <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-snug">
                                    {entry.description}
                                  </p>
                                </div>
                              </label>
                            );
                          })}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </Card>
          );
        })}
      </div>

      {/* Live Aggregation & Serialized Scope Preview */}
      <SectionCard
        title="Live Serialized OAuth Scope Payload"
        description="Exact space-delimited canonical scope string transmitted in Authorization Code + PKCE (S256) requests. Never auto-injects OIDC or offline placeholder scopes."
        icon={KeyRound}
        actions={
          <Button
            variant="outline"
            size="sm"
            disabled={!effectiveScopeString}
            onClick={() => {
              navigator.clipboard?.writeText(effectiveScopeString);
              toast.info(`Copied ${effectiveScopes.length} canonical OAuth scope(s).`);
            }}
          >
            <Copy className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Copy Scope String</span>
          </Button>
        }
      >
        <div className="space-y-3 text-xs">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-zinc-500 dark:text-zinc-400 font-mono">
            <span>Scopes: {effectiveScopes.length}</span>
            <span>Payload: {effectiveScopeBytes.toLocaleString()} bytes</span>
            <span>
              Est. Authorize URL: {estimatedAuthorizeUrlLength.toLocaleString()} /{' '}
              {draft.maxAuthorizeUrlLength.toLocaleString()} chars
            </span>
          </div>
          <div className="max-h-44 overflow-y-auto p-3 rounded-lg bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 font-mono text-[11px] text-zinc-800 dark:text-zinc-200 break-all leading-relaxed">
            {effectiveScopeString || 'No scopes selected.'}
          </div>
        </div>
      </SectionCard>

      {/* Create / Edit Custom Permission Profile Modal */}
      <ModalDialog
        open={profileModalOpen}
        onClose={() => setProfileModalOpen(false)}
        title={editingProfile ? 'Update Custom Permission Profile' : 'Save Current Selection as Custom Profile'}
        subtitle={`Snapshots your current selection (${effectiveScopes.length} canonical scopes, ${effectiveScopeBytes} bytes) for reuse across Cloudflare authorizations.`}
        maxWidthClass="max-w-md"
        preventClose={profileSaving}
      >
        <form onSubmit={handleSaveCustomProfile} className="space-y-4">
          <FormField id="cf-custom-profile-name" label="Profile Name" required>
            <Input
              id="cf-custom-profile-name"
              type="text"
              required
              value={profileName}
              onChange={(e) => setProfileName(e.target.value)}
              placeholder="e.g. Workers + D1 Production Operator"
            />
          </FormField>
          <FormField id="cf-custom-profile-desc" label="Description">
            <Textarea
              id="cf-custom-profile-desc"
              rows={3}
              value={profileDescription}
              onChange={(e) => setProfileDescription(e.target.value)}
              placeholder="Explain what Cloudflare operations this profile authorizes..."
            />
          </FormField>
          <div className="flex justify-end gap-2 pt-3 border-t border-zinc-200 dark:border-zinc-800">
            <Button variant="outline" size="md" onClick={() => setProfileModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="md" loading={profileSaving}>
              {editingProfile ? 'Save Profile Changes' : 'Create Profile'}
            </Button>
          </div>
        </form>
      </ModalDialog>

      {/* Delete Custom Profile Confirm */}
      <ConfirmDialog
        open={Boolean(deleteProfileTarget)}
        onClose={() => setDeleteProfileTarget(null)}
        onConfirm={executeDeleteCustomProfile}
        variant="danger"
        busy={deletingProfile}
        title="Delete Custom Permission Profile"
        message="Remove this saved permission profile from your organization?"
        detail={
          deleteProfileTarget
            ? `${deleteProfileTarget.name} (${deleteProfileTarget.resolvedScopeCount} scopes)`
            : undefined
        }
        confirmLabel="Delete Profile"
      />
    </div>
  );
}
