/**
 * socFunctions.js — Client-side callable function wrappers
 *
 * PURPOSE:
 *   All critical SOC actions that previously used updateDoc() directly now call
 *   Cloud Functions instead. This moves state validation, role verification, and
 *   audit logging to the server — the client is untrusted.
 *
 * USAGE:
 *   import { callEscalateIncident, callApproveEscalation } from './utils/socFunctions';
 *   const result = await callEscalateIncident(incidentId);
 *
 * ERROR HANDLING:
 *   All functions throw FirebaseFunctionsError on failure.
 *   The error.code is a standard HttpsError code (e.g., "permission-denied").
 *   Wrap calls in try/catch and show the error.message to the user.
 */

import { getFunctions, httpsCallable } from "firebase/functions";
import { app } from "../firebase"; // import the Firebase app instance

// Get the Functions instance pointed at our region
const functions = getFunctions(app, "asia-south1");

// ─────────────────────────────────────────────────────────────────────────────
// Generic safe caller with error normalisation
// ─────────────────────────────────────────────────────────────────────────────
async function callFn(name, data) {
  const fn = httpsCallable(functions, name);
  try {
    const result = await fn(data);
    return result.data;
  } catch (err) {
    // Rethrow with clean message for UI consumption
    const message = err?.message || "Unknown server error";
    const code = err?.code || "unknown";
    const error = new Error(message);
    error.code = code;
    throw error;
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// CALLABLE WRAPPERS
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Escalate an incident.
 * L1 users → escalates to SOC L2 directly
 * L2 users → submits escalation request to Manager queue
 */
export async function callEscalateIncident(incidentId) {
  return callFn("escalateIncident", { incidentId });
}

/**
 * SOC Manager approves an escalation request → assigns incident to IR Team
 */
export async function callApproveEscalation(incidentId) {
  return callFn("approveEscalation", { incidentId });
}

/**
 * SOC Manager denies an escalation request → returns incident to investigation
 * @param {string} reason  Optional reason string shown in audit trail
 */
export async function callDenyEscalation(incidentId, reason = "") {
  return callFn("denyEscalation", { incidentId, reason });
}

/**
 * IR Team performs a containment action on an assigned incident
 * @param {string} actionType  One of: isolate_host | block_ip | disable_account |
 *                             terminate_session | quarantine_file
 */
export async function callPerformContainment(incidentId, actionType) {
  return callFn("performContainment", { incidentId, actionType });
}

/**
 * SOC Manager approves containment → resolves the incident
 */
export async function callApproveContainment(incidentId) {
  return callFn("approveContainment", { incidentId });
}

/**
 * SOC Manager locks or unlocks an incident
 * @param {boolean} lock  true = lock, false = unlock
 */
export async function callLockIncident(incidentId, lock) {
  return callFn("lockIncident", { incidentId, lock });
}

/**
 * Admin updates a user's role (only Admin can call this successfully)
 */
export async function callUpdateRole(targetUid, newRole, newTeam, newAnalystLevel) {
  return callFn("updateRole", { targetUid, newRole, newTeam, newAnalystLevel });
}

/**
 * Generic status update validated by server-side state machine.
 * Replaces all direct updateDoc status changes.
 * @param {string} nextStatus  Target status (must be a valid transition from current)
 * @param {string} note        Optional audit note
 */
export async function callUpdateIncidentStatus(incidentId, nextStatus, note = "") {
  return callFn("updateIncidentStatus", { incidentId, nextStatus, note });
}

/**
 * Unified governance dispatcher — manager-only actions.
 *
 * @param {string} incidentId  Target incident
 * @param {string} actionType  One of:
 *   OVERRIDE_DECISION | SLA_OVERRIDE | TRANSFER_OWNERSHIP |
 *   CONVERT_TO_THREAT_HUNT | REOPEN_INCIDENT | REJECT_CONTAINMENT |
 *   ACCEPT_RISK | TAG_RCA | TAG_PIR
 * @param {object} payload     Action-specific data. reason is REQUIRED for all.
 *
 * Examples:
 *   callGovernanceAction(id, "SLA_OVERRIDE",         { newUrgency: "critical", reason: "SLA breach risk" })
 *   callGovernanceAction(id, "TRANSFER_OWNERSHIP",   { newAssignedTo: "IR Team", reason: "Escalating severity" })
 *   callGovernanceAction(id, "CONVERT_TO_THREAT_HUNT",{ reason: "Lateral movement suspected" })
 *   callGovernanceAction(id, "OVERRIDE_DECISION",    { targetField: "triageStatus", newValue: "confirmed", reason: "..." })
 *   callGovernanceAction(id, "ACCEPT_RISK",          { reason: "Risk below threshold" })
 *   callGovernanceAction(id, "TAG_RCA",              { reason: "Post-breach analysis required" })
 *   callGovernanceAction(id, "TAG_PIR",              { reason: "Mandatory PIR for critical incidents" })
 *   callGovernanceAction(id, "REOPEN_INCIDENT",      { reason: "New IOCs found" })
 *   callGovernanceAction(id, "REJECT_CONTAINMENT",   { reason: "Containment incomplete" })
 */
export async function callGovernanceAction(incidentId, actionType, payload = {}) {
  return callFn("governanceActions", { incidentId, actionType, payload });
}
