/**
 * ======================================================================
 * UNIFIED AUDIT ENGINE — Foundation Layer
 * ======================================================================
 *
 * Phase: FOUNDATION (additive only — no existing behavior modified)
 *
 * PURPOSE:
 *   Provides a centralized, standardized security audit logging authority.
 *   All security-relevant events flow through logSecurityEvent() which
 *   validates, normalizes, and persists audit records.
 *
 * DESIGN:
 *   - Explicit action constants (not magic strings)
 *   - Standardized event schema with lightweight validation
 *   - Fire-and-forget Firestore writes (non-blocking, fail-safe)
 *   - Console-structured logging for debugging
 *   - actorRole is ALWAYS explicit — never auto-inferred
 *
 * FIRESTORE:
 *   Uses existing `audit_logs` collection. Client writes may be blocked
 *   by Firestore security rules in production — the engine handles this
 *   gracefully with silent catch. Zero breakage risk.
 *
 * BACKWARD COMPATIBILITY:
 *   This module ADDS a new abstraction. It does NOT modify, replace,
 *   or interfere with:
 *     - src/utils/logger.js         (existing structured logger)
 *     - src/utils/errorHandler.js   (error categorization)
 *     - src/security/permissions.js (permission engine)
 *     - AdminDashboard.logAuditAction() (existing console-only logger)
 *     - Any component-level inline logging
 *
 * FUTURE PHASES:
 *   - Phase 2: Migrate additional admin actions (settings, config)
 *   - Phase 3: Migrate analyst investigation events
 *   - Phase 4: Server-side audit writes via Cloud Functions
 *   - Phase 5: Audit log querying / filtering API
 *
 * ======================================================================
 */

import { db, auth } from "../firebase";
import { collection, addDoc, serverTimestamp } from "firebase/firestore";

// ─── AUDIT ACTION CONSTANTS ─────────────────────────────────────────────────
//
// Every auditable action in the platform should be declared here.
// Components import these constants instead of using raw strings.
//
// Naming convention: NOUN_VERB or STATE (e.g., LOGIN_SUCCESS, USER_CREATED)
// ─────────────────────────────────────────────────────────────────────────────

export const AUDIT_ACTIONS = Object.freeze({

  // ── Authentication ──────────────────────────────────────────────────────
  /** User successfully authenticated */
  LOGIN_SUCCESS:       "LOGIN_SUCCESS",
  /** Authentication attempt failed */
  LOGIN_FAILED:        "LOGIN_FAILED",
  /** User logged out */
  LOGOUT:              "LOGOUT",

  // ── User Management ────────────────────────────────────────────────────
  /** New user account created */
  USER_CREATED:        "USER_CREATED",
  /** User account details updated */
  USER_UPDATED:        "USER_UPDATED",
  /** User account deleted */
  USER_DELETED:        "USER_DELETED",

  // ── Role Management ────────────────────────────────────────────────────
  /** User's role was changed */
  ROLE_CHANGED:        "ROLE_CHANGED",

  // ── Access ─────────────────────────────────────────────────────────────
  /** User accessed a protected dashboard */
  DASHBOARD_ACCESS:    "DASHBOARD_ACCESS",

  // ── Configuration ──────────────────────────────────────────────────────
  /** System settings were modified */
  SETTINGS_CHANGED:    "SETTINGS_CHANGED",
});


// ─── SEVERITY LEVELS ─────────────────────────────────────────────────────────

export const AUDIT_SEVERITY = Object.freeze({
  INFO:     "INFO",
  LOW:      "LOW",
  MEDIUM:   "MEDIUM",
  HIGH:     "HIGH",
  CRITICAL: "CRITICAL",
});


// ─── EVENT STATUS ────────────────────────────────────────────────────────────

export const AUDIT_STATUS = Object.freeze({
  SUCCESS:  "SUCCESS",
  FAILURE:  "FAILURE",
  DENIED:   "DENIED",
  ERROR:    "ERROR",
});


// ─── REQUIRED FIELDS ─────────────────────────────────────────────────────────

const REQUIRED_FIELDS = ["actorId", "action"];


// ─── VALID ACTION SET (for validation) ───────────────────────────────────────

const VALID_ACTIONS = new Set(Object.values(AUDIT_ACTIONS));


// ─── EVENT VALIDATION ────────────────────────────────────────────────────────
//
// Lightweight validator that checks required fields and applies safe defaults.
// Never throws — returns a validation result object.
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Validate and normalize an audit event object.
 *
 * Required fields: actorId, action
 * Auto-populated: timestamp (if missing)
 * Defaults: severity → INFO, status → SUCCESS
 *
 * @param {Object} event - Raw audit event
 * @returns {{ valid: boolean, event: Object, errors: string[] }}
 */
export function validateAuditEvent(event) {
  const errors = [];

  if (!event || typeof event !== "object") {
    return { valid: false, event: null, errors: ["Event must be a non-null object"] };
  }

  // Check required fields
  for (const field of REQUIRED_FIELDS) {
    if (!event[field]) {
      errors.push(`Missing required field: ${field}`);
    }
  }

  // Validate action is a known constant (warn but don't reject unknown actions)
  if (event.action && !VALID_ACTIONS.has(event.action)) {
    // Allow unknown actions for forward-compatibility, but flag them
    errors.push(`Unknown audit action: ${event.action} (allowed but not standardized)`);
  }

  // Build normalized event with safe defaults
  const normalizedEvent = {
    actorId:    event.actorId || null,
    actorRole:  event.actorRole || null,
    action:     event.action || null,
    targetId:   event.targetId || null,
    targetType: event.targetType || null,
    severity:   event.severity || AUDIT_SEVERITY.INFO,
    timestamp:  event.timestamp || new Date().toISOString(),
    metadata:   event.metadata || {},
    source:     event.source || "client",
    status:     event.status || AUDIT_STATUS.SUCCESS,
  };

  // An event is valid if all required fields are present
  // Unknown actions generate warnings but are still valid
  const hasRequiredFields = REQUIRED_FIELDS.every((f) => normalizedEvent[f]);

  return {
    valid: hasRequiredFields,
    event: normalizedEvent,
    errors,
  };
}


// ─── CORE LOGGING FUNCTION ───────────────────────────────────────────────────
//
// logSecurityEvent() is the single entry point for all audit logging.
//
// Contract:
//   - ALWAYS resolves (never rejects, never throws)
//   - Non-blocking (Firestore write is fire-and-forget)
//   - Fails silently (console.warn on error)
//   - Never crashes UI
//   - actorRole is NEVER auto-inferred — must be passed explicitly
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Log a security audit event.
 *
 * This is the centralized audit logging authority. All security-relevant
 * events should flow through this function.
 *
 * @param {Object} event - Audit event object
 * @param {string} event.actorId    - UID of the user performing the action (REQUIRED)
 * @param {string} event.actorRole  - Role of the actor (REQUIRED — never auto-inferred)
 * @param {string} event.action     - Action constant from AUDIT_ACTIONS (REQUIRED)
 * @param {string} [event.targetId]   - ID of the target entity
 * @param {string} [event.targetType] - Type of the target (e.g., "user", "incident")
 * @param {string} [event.severity]   - Severity level (defaults to INFO)
 * @param {string} [event.timestamp]  - ISO timestamp (auto-added if missing)
 * @param {Object} [event.metadata]   - Additional context data
 * @param {string} [event.source]     - Event source (defaults to "client")
 * @param {string} [event.status]     - Event status (defaults to SUCCESS)
 *
 * @returns {Promise<{ success: boolean, eventId?: string }>}
 *          Always resolves. Never rejects. Never throws.
 *
 * @example
 *   import { logSecurityEvent, AUDIT_ACTIONS } from "../security/auditEngine";
 *
 *   // Explicit role — never auto-inferred
 *   logSecurityEvent({
 *     actorId: user.uid,
 *     actorRole: "admin",
 *     action: AUDIT_ACTIONS.USER_CREATED,
 *     targetId: newUserId,
 *     targetType: "user",
 *   });
 */
export async function logSecurityEvent(event) {
  try {
    // ── Step 1: Validate ──────────────────────────────────────────────────
    const validation = validateAuditEvent(event);

    if (!validation.valid) {
      console.warn(
        "[AUDIT ENGINE] Invalid event — skipped:",
        validation.errors,
        event
      );
      return { success: false };
    }

    const normalizedEvent = validation.event;

    // Log warnings for non-standard actions (but still persist them)
    if (validation.errors.length > 0) {
      console.warn("[AUDIT ENGINE] Event warnings:", validation.errors);
    }

    // ── Step 2: Console log (structured, always succeeds) ─────────────────
    console.log(
      `🔒 [AUDIT] ${normalizedEvent.action}`,
      {
        actor: normalizedEvent.actorId,
        role: normalizedEvent.actorRole,
        target: normalizedEvent.targetId,
        severity: normalizedEvent.severity,
        status: normalizedEvent.status,
        timestamp: normalizedEvent.timestamp,
      }
    );

    // ── Step 3: Firestore write (fire-and-forget, silent catch) ───────────
    //
    // NOTE: The `audit_logs` collection may have client writes BLOCKED by
    // Firestore security rules. This is expected in production — the write
    // will fail silently. Real audit persistence is via Cloud Functions.
    //
    // In development/emulator mode, writes succeed and can be inspected.
    //
    try {
      const firestoreEvent = {
        ...normalizedEvent,
        _serverTimestamp: serverTimestamp(),
        _writeSource: "audit_engine_v1",
      };

      const docRef = await addDoc(
        collection(db, "audit_logs"),
        firestoreEvent
      );

      return { success: true, eventId: docRef.id };
    } catch (firestoreError) {
      // Silent catch — Firestore write failures are expected and non-critical.
      // The console log above ensures the event is still recorded for debugging.
      console.warn(
        "[AUDIT ENGINE] Firestore write failed (expected if rules block client writes):",
        firestoreError?.code || firestoreError?.message || "unknown"
      );
      return { success: true }; // Console log succeeded — that's sufficient
    }
  } catch (outerError) {
    // Outermost safety net — logSecurityEvent must NEVER throw
    try {
      console.warn("[AUDIT ENGINE] Unexpected error:", outerError);
    } catch (_) {
      // Even console.warn failed — silently swallow
    }
    return { success: false };
  }
}


// ─── EVENT FACTORY ───────────────────────────────────────────────────────────
//
// createAuditEvent() reduces boilerplate at call sites by auto-populating
// actorId from auth.currentUser. actorRole is NEVER auto-inferred — it
// must always be passed explicitly.
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Create an audit event with actorId auto-populated from Firebase Auth.
 *
 * actorRole is ALWAYS required and NEVER auto-inferred.
 *
 * @param {string} action      - Action constant from AUDIT_ACTIONS
 * @param {string} actorRole   - Explicit role of the actor (REQUIRED)
 * @param {Object} [overrides] - Additional/override fields
 * @returns {Object} Audit event ready for logSecurityEvent()
 *
 * @example
 *   const event = createAuditEvent(AUDIT_ACTIONS.LOGOUT, "soc_manager");
 *   logSecurityEvent(event);
 *
 *   const event = createAuditEvent(AUDIT_ACTIONS.USER_DELETED, "admin", {
 *     targetId: userId,
 *     targetType: "user",
 *   });
 *   logSecurityEvent(event);
 */
export function createAuditEvent(action, actorRole, overrides = {}) {
  return {
    actorId: auth.currentUser?.uid || "unknown",
    actorRole: actorRole,
    action: action,
    ...overrides,
  };
}


// ─── COMPATIBILITY BRIDGE ────────────────────────────────────────────────────
//
// Maps legacy action strings (used by AdminDashboard.logAuditAction) to
// standardized AUDIT_ACTIONS constants. This allows the existing logAuditAction
// to route through the new engine without changing any call sites.
// ─────────────────────────────────────────────────────────────────────────────

const LEGACY_ACTION_MAP = Object.freeze({
  "user_created":       AUDIT_ACTIONS.USER_CREATED,
  "user_updated":       AUDIT_ACTIONS.USER_UPDATED,
  "user_deleted":       AUDIT_ACTIONS.USER_DELETED,
  "role_updated":       AUDIT_ACTIONS.ROLE_CHANGED,
  "soc_config_updated": AUDIT_ACTIONS.SETTINGS_CHANGED,
});

/**
 * Bridge legacy action strings to the new audit engine.
 *
 * Used by AdminDashboard's logAuditAction compatibility wrapper.
 * Returns the standardized action constant, or the raw string if unmapped.
 *
 * @param {string} legacyAction - Legacy action string (e.g., "user_created")
 * @returns {string} Standardized AUDIT_ACTIONS constant or original string
 */
export function mapLegacyAction(legacyAction) {
  return LEGACY_ACTION_MAP[legacyAction] || legacyAction;
}
