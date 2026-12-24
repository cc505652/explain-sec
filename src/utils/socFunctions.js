/**
 * socFunctions.js — Client-side HTTP function wrappers
 *
 * PURPOSE:
 *   All critical SOC actions that previously used updateDoc() directly now call
 *   Cloud Functions via HTTP. This moves state validation, role verification, and
 *   audit logging to the server — the client is untrusted.
 *
 * USAGE:
 *   import { callEscalateIncident, callApproveEscalation } from './utils/socFunctions';
 *   const result = await callEscalateIncident(incidentId);
 *
 * ERROR HANDLING:
 *   All functions throw Error on failure with message from server.
 *   Wrap calls in try/catch and show the error.message to the user.
 */

import { getAuth } from "firebase/auth";
import { app } from "../firebase"; // import the Firebase app instance

// Get the Firebase auth instance
const auth = getAuth(app);

// Base URL for Cloud Functions in asia-south1 region
const FUNCTIONS_BASE_URL = "https://asia-south1-explain-sec.cloudfunctions.net";

// ─────────────────────────────────────────────────────────────────────────────
// HTTP CALL WRAPPERS
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Escalate an incident.
 * L1 users → escalates to SOC L2 directly
 * L2 users → submits escalation request to Manager queue
 */
export async function callEscalateIncident(incidentId) {
  const user = auth.currentUser;
  if (!user) throw new Error("User not authenticated");
  
  const token = await user.getIdToken();
  console.log("[HTTP Request] escalateIncident", { incidentId });
  
  const res = await fetch(`${FUNCTIONS_BASE_URL}/escalateIncident`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": `Bearer ${token}` },
    body: JSON.stringify({ incidentId })
  });

  if (!res.ok) {
    const err = await res.json();
    console.error("[HTTP Error] escalateIncident", err);
    throw new Error(err.error || "Request failed");
  }

  const data = await res.json();
  console.log("[HTTP Response] escalateIncident", data);
  return data;
}

/**
 * SOC Manager approves an escalation request → assigns incident to IR Team
 */
export async function callApproveEscalation(incidentId) {
  const user = auth.currentUser;
  if (!user) throw new Error("User not authenticated");
  
  const token = await user.getIdToken();
  console.log("[HTTP Request] approveEscalation", { incidentId });
  
  const res = await fetch(`${FUNCTIONS_BASE_URL}/approveEscalation`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": `Bearer ${token}` },
    body: JSON.stringify({ incidentId })
  });

  if (!res.ok) {
    const err = await res.json();
    console.error("[HTTP Error] approveEscalation", err);
    throw new Error(err.error || "Request failed");
  }

  const data = await res.json();
  console.log("[HTTP Response] approveEscalation", data);
  return data;
}

/**
 * SOC Manager denies an escalation request → returns incident to investigation
 * @param {string} reason  Optional reason string shown in audit trail
 */
export async function callDenyEscalation(incidentId, reason = "") {
  const user = auth.currentUser;
  if (!user) throw new Error("User not authenticated");
  
  const token = await user.getIdToken();
  console.log("[HTTP Request] denyEscalation", { incidentId, reason });
  
  const res = await fetch(`${FUNCTIONS_BASE_URL}/denyEscalation`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": `Bearer ${token}` },
    body: JSON.stringify({ incidentId, reason })
  });

  if (!res.ok) {
    const err = await res.json();
    console.error("[HTTP Error] denyEscalation", err);
    throw new Error(err.error || "Request failed");
  }

  const data = await res.json();
  console.log("[HTTP Response] denyEscalation", data);
  return data;
}

/**
 * IR Team performs a containment action on an assigned incident
 * @param {string} actionType  One of: isolate_host | block_ip | disable_account |
 *                             terminate_session | quarantine_file
 */
export async function callPerformContainment(incidentId, actionType) {
  const user = auth.currentUser;
  if (!user) throw new Error("User not authenticated");
  
  const token = await user.getIdToken();
  console.log("[HTTP Request] performContainment", { incidentId, actionType });
  
  const res = await fetch(`${FUNCTIONS_BASE_URL}/performContainment`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": `Bearer ${token}` },
    body: JSON.stringify({ incidentId, actionType })
  });

  if (!res.ok) {
    const err = await res.json();
    console.error("[HTTP Error] performContainment", err);
    throw new Error(err.error || "Request failed");
  }

  const data = await res.json();
  console.log("[HTTP Response] performContainment", data);
  return data;
}

/**
 * SOC Manager approves containment → resolves the incident
 */
export async function callApproveContainment(incidentId) {
  const user = auth.currentUser;
  if (!user) throw new Error("User not authenticated");
  
  const token = await user.getIdToken();
  console.log("[HTTP Request] approveContainment", { incidentId });
  
  const res = await fetch(`${FUNCTIONS_BASE_URL}/approveContainment`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": `Bearer ${token}` },
    body: JSON.stringify({ incidentId })
  });

  if (!res.ok) {
    const err = await res.json();
    console.error("[HTTP Error] approveContainment", err);
    throw new Error(err.error || "Request failed");
  }

  const data = await res.json();
  console.log("[HTTP Response] approveContainment", data);
  return data;
}

/**
 * SOC Manager locks or unlocks an incident
 * @param {boolean} lock  true = lock, false = unlock
 */
export async function callLockIncident(incidentId, lock) {
  const user = auth.currentUser;
  if (!user) throw new Error("User not authenticated");
  
  const token = await user.getIdToken();
  console.log("[HTTP Request] lockIncident", { incidentId, lock });
  
  const res = await fetch(`${FUNCTIONS_BASE_URL}/lockIncident`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": `Bearer ${token}` },
    body: JSON.stringify({ incidentId, lock })
  });

  if (!res.ok) {
    const err = await res.json();
    console.error("[HTTP Error] lockIncident", err);
    throw new Error(err.error || "Request failed");
  }

  const data = await res.json();
  console.log("[HTTP Response] lockIncident", data);
  return data;
}

/**
 * Admin updates a user's role (only Admin can call this successfully)
 */
export async function callUpdateRole(targetUid, newRole, newTeam, newAnalystLevel) {
  const user = auth.currentUser;
  if (!user) throw new Error("User not authenticated");
  
  const token = await user.getIdToken();
  console.log("[HTTP Request] updateRole", { targetUid, newRole, newTeam, newAnalystLevel });
  
  const res = await fetch(`${FUNCTIONS_BASE_URL}/updateRole`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": `Bearer ${token}` },
    body: JSON.stringify({ targetUid, newRole, newTeam, newAnalystLevel })
  });

  if (!res.ok) {
    const err = await res.json();
    console.error("[HTTP Error] updateRole", err);
    throw new Error(err.error || "Request failed");
  }

  const data = await res.json();
  console.log("[HTTP Response] updateRole", data);
  return data;
}

/**
 * Generic status update validated by server-side state machine.
 * Replaces all direct updateDoc status changes.
 * @param {string} nextStatus  Target status (must be a valid transition from current)
 * @param {string} note        Optional audit note
 */
export async function callUpdateIncidentStatus(incidentId, nextStatus, note = "") {
  const user = auth.currentUser;
  if (!user) throw new Error("User not authenticated");
  
  const token = await user.getIdToken();
  console.log("[HTTP Request] updateIncidentStatus", { incidentId, nextStatus, note });
  
  const res = await fetch(`${FUNCTIONS_BASE_URL}/updateIncidentStatus`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": `Bearer ${token}` },
    body: JSON.stringify({ incidentId, nextStatus, note })
  });

  if (!res.ok) {
    const err = await res.json();
    console.error("[HTTP Error] updateIncidentStatus", err);
    throw new Error(err.error || "Request failed");
  }

  const data = await res.json();
  console.log("[HTTP Response] updateIncidentStatus", data);
  return data;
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
  const user = auth.currentUser;
  if (!user) throw new Error("User not authenticated");
  
  const token = await user.getIdToken();
  console.log("[HTTP Request] governanceActions", { incidentId, actionType, payload });
  
  const res = await fetch(`${FUNCTIONS_BASE_URL}/governanceActions`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": `Bearer ${token}` },
    body: JSON.stringify({ incidentId, actionType, payload })
  });

  if (!res.ok) {
    const err = await res.json();
    console.error("[HTTP Error] governanceActions", err);
    throw new Error(err.error || "Request failed");
  }

  const data = await res.json();
  console.log("[HTTP Response] governanceActions", data);
  return data;
}

// ── Phase 2: Incident Intelligence Wrappers ──────────────────────────────────

/**
 * Update tags on an incident.
 * @param {string} incidentId
 * @param {string[]} tags - array of tag strings
 */
export async function callUpdateTags(incidentId, tags) {
  return callGovernanceAction(incidentId, "UPDATE_TAGS", { tags });
}

/**
 * Add evidence to an incident.
 * @param {string} incidentId
 * @param {Object} evidence - { type: "file"|"link"|"note"|"screenshot", content?, url?, description? }
 */
export async function callAddEvidence(incidentId, evidence) {
  return callGovernanceAction(incidentId, "ADD_EVIDENCE", { evidence });
}

/**
 * Update risk assessment on an incident.
 * @param {string} incidentId
 * @param {Object} params - { riskScore?, confidenceScore?, attackStage?, ownerUid? }
 */
export async function callUpdateRiskScore(incidentId, { riskScore, confidenceScore, attackStage, ownerUid } = {}) {
  return callGovernanceAction(incidentId, "UPDATE_RISK_SCORE", {
    riskScore, confidenceScore, attackStage, ownerUid,
  });
}

// ── Phase 4: Bulk Operations ─────────────────────────────────────────────────

/**
 * Execute a governance action across multiple incidents.
 * Max 20 incidents per call. Returns { results, summary }.
 *
 * @param {string[]} incidentIds - array of incident IDs (max 20)
 * @param {string} actionType - LOCK | UNLOCK | UPDATE_TAGS | ASSIGN | ESCALATE | UPDATE_RISK_SCORE
 * @param {Object} payload - action-specific data
 */
export async function callBulkGovernanceAction(incidentIds, actionType, payload = {}) {
  const user = auth.currentUser;
  if (!user) throw new Error("User not authenticated");
  
  const token = await user.getIdToken();
  console.log("[HTTP Request] bulkGovernanceAction", { incidentIds, actionType, payload });
  
  const res = await fetch(`${FUNCTIONS_BASE_URL}/bulkGovernanceAction`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": `Bearer ${token}` },
    body: JSON.stringify({ incidentIds, actionType, payload })
  });

  if (!res.ok) {
    const err = await res.json();
    console.error("[HTTP Error] bulkGovernanceAction", err);
    throw new Error(err.error || "Request failed");
  }

  const data = await res.json();
  console.log("[HTTP Response] bulkGovernanceAction", data);
  return data;
}
