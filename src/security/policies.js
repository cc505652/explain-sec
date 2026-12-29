/**
 * ======================================================================
 * CENTRALIZED GOVERNANCE POLICY REGISTRY — Foundation Layer
 * ======================================================================
 *
 * Phase: FOUNDATION (additive only — no existing behavior modified)
 *
 * PURPOSE:
 *   Provides a centralized, immutable registry of governance policies
 *   and their role-based mappings. This becomes the canonical source of
 *   truth for authorization policy definitions that future governance
 *   phases will use to enforce access control.
 *
 * DESIGN:
 *   - Explicit policy constants (not magic strings)
 *   - Explicit role → policy-set mappings (not numeric thresholds)
 *   - Mappings mirror CURRENT platform behavior EXACTLY
 *   - Synchronous, deterministic helpers only
 *   - No Firestore access, no async, no side effects
 *   - Safe defaults: unknown roles/policies → false (deny)
 *
 * RELATIONSHIP TO EXISTING MODULES:
 *   - permissions.js:  Fine-grained operational permissions (action-level)
 *   - roleEngine.js:   Numeric threshold-based RBAC (legacy)
 *   - policies.js:     Coarse-grained governance policies (capability-level)
 *
 *   All three coexist safely. This module does NOT replace or interfere
 *   with either existing system. It provides a governance-oriented view
 *   of the same canonical roles.
 *
 * BACKWARD COMPATIBILITY:
 *   This module ADDS a new abstraction. It does NOT modify, replace,
 *   or interfere with:
 *     - src/security/permissions.js  (permission engine)
 *     - src/security/auditEngine.js  (audit engine)
 *     - src/utils/roleEngine.js      (legacy RBAC)
 *     - src/utils/normalizeRole.js   (role normalization)
 *     - src/App.jsx                  (routing / ProtectedRoute)
 *     - Any component-level inline role checks
 *
 * FUTURE PHASES:
 *   - Phase 2: Wire hasPolicy() into ProtectedRoute
 *   - Phase 3: Replace inline role checks in dashboards
 *   - Phase 4: Firestore-backed dynamic policy overrides
 *   - Phase 5: Audit integration for policy check logging
 *
 * ======================================================================
 */

import { normalizeRole } from "../utils/normalizeRole";

// ─── GOVERNANCE POLICY CONSTANTS ─────────────────────────────────────────────
//
// Every governance policy in the platform is declared here as a constant.
// These represent coarse-grained CAPABILITIES, not fine-grained actions.
//
// Naming convention: VERB_NOUN (e.g., MANAGE_USERS, VIEW_GOVERNANCE)
// ─────────────────────────────────────────────────────────────────────────────

export const POLICIES = Object.freeze({

  // ── Incident Access ─────────────────────────────────────────────────────
  /** View incidents (own or assigned) */
  VIEW_INCIDENTS:          "view_incidents",
  /** Submit new incidents */
  SUBMIT_INCIDENTS:        "submit_incidents",

  // ── Investigation ───────────────────────────────────────────────────────
  /** Perform investigation activities (triage, evidence, classification) */
  INVESTIGATE_INCIDENTS:   "investigate_incidents",
  /** Escalate incidents to a higher tier */
  ESCALATE_INCIDENTS:      "escalate_incidents",

  // ── Containment ─────────────────────────────────────────────────────────
  /** Request containment actions */
  REQUEST_CONTAINMENT:     "request_containment",
  /** Execute containment actions (IR-level) */
  EXECUTE_CONTAINMENT:     "execute_containment",
  /** Approve containment actions (Manager/Admin governance) */
  APPROVE_CONTAINMENT:     "approve_containment",

  // ── Incident Governance ─────────────────────────────────────────────────
  /** Reassign incidents to different analysts/teams */
  REASSIGN_INCIDENTS:      "reassign_incidents",
  /** Lock/unlock incidents (governance control) */
  LOCK_INCIDENTS:          "lock_incidents",
  /** Close/resolve incidents */
  CLOSE_INCIDENTS:         "close_incidents",
  /** Reopen resolved incidents */
  REOPEN_INCIDENTS:        "reopen_incidents",

  // ── Escalation Governance ───────────────────────────────────────────────
  /** Approve or reject escalation requests */
  APPROVE_ESCALATIONS:     "approve_escalations",

  // ── Governance & Compliance ─────────────────────────────────────────────
  /** View governance dashboards and compliance data */
  VIEW_GOVERNANCE:         "view_governance",
  /** Override workflow decisions (SLA, triage, etc.) */
  OVERRIDE_DECISIONS:      "override_decisions",

  // ── Analytics & Reporting ───────────────────────────────────────────────
  /** View analytics dashboards */
  VIEW_ANALYTICS:          "view_analytics",
  /** Export analytics data */
  EXPORT_ANALYTICS:        "export_analytics",

  // ── Audit ───────────────────────────────────────────────────────────────
  /** View audit logs */
  VIEW_AUDIT_LOGS:         "view_audit_logs",

  // ── Administration ──────────────────────────────────────────────────────
  /** Manage user accounts (create, update, delete, suspend) */
  MANAGE_USERS:            "manage_users",
  /** Manage role assignments and definitions */
  MANAGE_ROLES:            "manage_roles",

  // ── Team Management ─────────────────────────────────────────────────────
  /** View team-wide fatigue/workload metrics */
  VIEW_TEAM_METRICS:       "view_team_metrics",
  /** Perform bulk operations across incidents */
  BULK_OPERATIONS:         "bulk_operations",
});


// ─── CANONICAL ROLES ─────────────────────────────────────────────────────────
//
// Mirrors the canonical roles from normalizeRole.js.
// Defined here to keep the policy registry self-contained.
// ─────────────────────────────────────────────────────────────────────────────

const ROLES = Object.freeze({
  SOC_L1:         "soc_l1",
  SOC_L2:         "soc_l2",
  SOC_MANAGER:    "soc_manager",
  IR:             "ir",
  ADMIN:          "admin",
  THREAT_HUNTER:  "threat_hunter",
  STUDENT:        "student",
});


// ─── ROLE → POLICY MAPPING ───────────────────────────────────────────────────
//
// Each role explicitly lists its governance policies.
// These mappings mirror CURRENT platform behavior EXACTLY:
//
//   - permissions.js ROLE_PERMISSION_MAP (fine-grained)
//   - roleEngine.js PERMISSION_MATRIX   (numeric thresholds)
//   - App.jsx ProtectedRoute allowedRoles (route access)
//   - Dashboard inline role checks       (component access)
//
// NO capabilities are invented, expanded, or reduced.
// Every entry is traceable to existing runtime behavior.
//
// Higher-privilege roles DO NOT automatically inherit lower-role policies.
// Every role's policy set is explicit and self-contained.
// ─────────────────────────────────────────────────────────────────────────────

const GP = POLICIES; // shorthand for readability

const ROLE_POLICY_MAP = Object.freeze({

  // ── Student ─────────────────────────────────────────────────────────────
  // Can submit incidents and view their own. No operational capabilities.
  // Source: permissions.js → STUDENT has SUBMIT_INCIDENT only
  // Source: App.jsx → student renders SubmitIssue + IssueList
  [ROLES.STUDENT]: Object.freeze(new Set([
    GP.VIEW_INCIDENTS,
    GP.SUBMIT_INCIDENTS,
  ])),

  // ── SOC Analyst L1 ─────────────────────────────────────────────────────
  // Front-line triage. Investigate, classify, escalate to L2.
  // Source: permissions.js → SOC_L1 set
  // Source: App.jsx → renders AnalystDashboard
  [ROLES.SOC_L1]: Object.freeze(new Set([
    GP.VIEW_INCIDENTS,
    GP.SUBMIT_INCIDENTS,
    GP.INVESTIGATE_INCIDENTS,
    GP.ESCALATE_INCIDENTS,
  ])),

  // ── SOC Analyst L2 ─────────────────────────────────────────────────────
  // Deeper investigation. Can request containment.
  // Source: permissions.js → SOC_L2 set (adds ADJUST_SEVERITY, REQUEST_CONTAINMENT)
  // Source: App.jsx → renders AnalystDashboard
  [ROLES.SOC_L2]: Object.freeze(new Set([
    GP.VIEW_INCIDENTS,
    GP.SUBMIT_INCIDENTS,
    GP.INVESTIGATE_INCIDENTS,
    GP.ESCALATE_INCIDENTS,
    GP.REQUEST_CONTAINMENT,
  ])),

  // ── Incident Response (IR) ─────────────────────────────────────────────
  // Executes containment. Deep technical investigation.
  // Source: permissions.js → IR set (has EXECUTE_CONTAINMENT)
  // Source: App.jsx → renders AnalystDashboard
  [ROLES.IR]: Object.freeze(new Set([
    GP.VIEW_INCIDENTS,
    GP.INVESTIGATE_INCIDENTS,
    GP.EXECUTE_CONTAINMENT,
  ])),

  // ── Threat Hunter ───────────────────────────────────────────────────────
  // Proactive investigation. Similar to IR with escalation capability.
  // Source: permissions.js → THREAT_HUNTER set
  // Source: App.jsx → renders AnalystDashboard
  [ROLES.THREAT_HUNTER]: Object.freeze(new Set([
    GP.VIEW_INCIDENTS,
    GP.INVESTIGATE_INCIDENTS,
    GP.ESCALATE_INCIDENTS,
  ])),

  // ── SOC Manager ─────────────────────────────────────────────────────────
  // Operational oversight. Approves escalations, containment, governance.
  // Source: permissions.js → SOC_MANAGER set (full governance suite)
  // Source: App.jsx → ProtectedRoute /soc-manager, /command-console, /analytics
  [ROLES.SOC_MANAGER]: Object.freeze(new Set([
    GP.VIEW_INCIDENTS,
    GP.APPROVE_CONTAINMENT,
    GP.REASSIGN_INCIDENTS,
    GP.LOCK_INCIDENTS,
    GP.CLOSE_INCIDENTS,
    GP.REOPEN_INCIDENTS,
    GP.APPROVE_ESCALATIONS,
    GP.VIEW_GOVERNANCE,
    GP.OVERRIDE_DECISIONS,
    GP.VIEW_ANALYTICS,
    GP.EXPORT_ANALYTICS,
    GP.VIEW_AUDIT_LOGS,
    GP.VIEW_TEAM_METRICS,
    GP.BULK_OPERATIONS,
  ])),

  // ── Admin ───────────────────────────────────────────────────────────────
  // Full platform access. All governance policies.
  // Source: permissions.js → ADMIN set (all permissions)
  // Source: App.jsx → ProtectedRoute /admin, /command-console, /analytics
  [ROLES.ADMIN]: Object.freeze(new Set([
    GP.VIEW_INCIDENTS,
    GP.SUBMIT_INCIDENTS,
    GP.INVESTIGATE_INCIDENTS,
    GP.ESCALATE_INCIDENTS,
    GP.REQUEST_CONTAINMENT,
    GP.EXECUTE_CONTAINMENT,
    GP.APPROVE_CONTAINMENT,
    GP.REASSIGN_INCIDENTS,
    GP.LOCK_INCIDENTS,
    GP.CLOSE_INCIDENTS,
    GP.REOPEN_INCIDENTS,
    GP.APPROVE_ESCALATIONS,
    GP.VIEW_GOVERNANCE,
    GP.OVERRIDE_DECISIONS,
    GP.VIEW_ANALYTICS,
    GP.EXPORT_ANALYTICS,
    GP.VIEW_AUDIT_LOGS,
    GP.MANAGE_USERS,
    GP.MANAGE_ROLES,
    GP.VIEW_TEAM_METRICS,
    GP.BULK_OPERATIONS,
  ])),
});


// ─── VALID POLICY SET (for validation) ───────────────────────────────────────

const VALID_POLICIES = Object.freeze(new Set(Object.values(POLICIES)));


// ─── CORE HELPER FUNCTIONS ───────────────────────────────────────────────────
//
// All helpers are:
//   - Synchronous (no async, no Firestore, no side effects)
//   - Deterministic (same inputs → same outputs, always)
//   - Fail-safe (unknown roles/policies → false/empty, never throws)
//   - Lightweight (Set.has lookups, no heavy computation)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Check whether a role has a specific governance policy.
 *
 * Safe defaults:
 *   - Unknown role     → false (deny)
 *   - Unknown policy   → false (deny)
 *   - null/undefined   → false (deny)
 *
 * @param {string} role   - Raw or canonical role string
 * @param {string} policy - Policy key (use POLICIES constants)
 * @returns {boolean} true if the role holds the policy
 *
 * @example
 *   import { hasPolicy, POLICIES } from "../security/policies";
 *   if (hasPolicy("admin", POLICIES.MANAGE_USERS)) { ... }
 */
export function hasPolicy(role, policy) {
  if (!role || !policy) return false;

  const canonical = normalizeRole(role);
  if (!canonical) return false;

  const policySet = ROLE_POLICY_MAP[canonical];
  if (!policySet) return false;

  return policySet.has(policy);
}

/**
 * Get the full set of governance policies for a given role.
 * Returns an empty array for unknown roles.
 *
 * @param {string} role - Raw or canonical role string
 * @returns {string[]} Array of policy keys
 *
 * @example
 *   getPoliciesForRole("soc_manager");
 *   // → ["view_incidents", "approve_containment", ...]
 */
export function getPoliciesForRole(role) {
  if (!role) return [];

  const canonical = normalizeRole(role);
  if (!canonical) return [];

  const policySet = ROLE_POLICY_MAP[canonical];
  if (!policySet) return [];

  return Array.from(policySet);
}

/**
 * Validate whether a policy string is a known, defined governance policy.
 *
 * @param {string} policy - Policy key to validate
 * @returns {boolean} true if the policy is defined in POLICIES
 *
 * @example
 *   validatePolicy("manage_users");  // → true
 *   validatePolicy("fly_to_moon");   // → false
 */
export function validatePolicy(policy) {
  if (!policy) return false;
  return VALID_POLICIES.has(policy);
}


// ─── ADDITIONAL UTILITY FUNCTIONS ────────────────────────────────────────────

/**
 * Get all roles that hold a specific governance policy.
 * Returns an empty array for unknown policies.
 *
 * @param {string} policy - Policy key
 * @returns {string[]} Array of canonical role strings
 *
 * @example
 *   getRolesWithPolicy(POLICIES.MANAGE_USERS);
 *   // → ["admin"]
 */
export function getRolesWithPolicy(policy) {
  if (!policy) return [];

  return Object.entries(ROLE_POLICY_MAP)
    .filter(([, policySet]) => policySet.has(policy))
    .map(([role]) => role);
}

/**
 * Get the full ROLE_POLICY_MAP (read-only).
 * Useful for admin dashboards that display the policy matrix.
 *
 * @returns {Object} Frozen map of role → Set<policy>
 */
export function getPolicyMatrix() {
  return ROLE_POLICY_MAP;
}
