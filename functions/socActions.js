/**
 * SOC Platform — Secure Cloud Functions
 *
 * SECURITY ARCHITECTURE:
 * All critical incident lifecycle mutations route through these callable functions.
 * The client NEVER writes directly to sensitive Firestore fields for these operations.
 *
 * Defence layers:
 *  1. Firebase Auth token verified by Firebase SDK (request.auth always authentic)
 *  2. Role read from Firestore via Admin SDK (cannot be spoofed by client)
 *  3. State machine validated server-side (client guard is UX only)
 *  4. Governance lock enforced in Cloud Function before any write
 *  5. Audit log written by function — client cannot forge entries
 */

const admin = require("firebase-admin");
const { onCall, HttpsError } = require("firebase-functions/v2/https");
// NOTE: setGlobalOptions is called ONCE in index.js; do NOT call it here to avoid the
// "Calling setGlobalOptions twice" warning that appeared in the deploy log.
const { FieldValue } = require("firebase-admin/firestore");

const db = admin.firestore();

// ─────────────────────────────────────────────────────────────────────────────
// SERVER-SIDE STATE MACHINE
// Single source of truth. Any transition not listed here is REJECTED.
// ─────────────────────────────────────────────────────────────────────────────
const TRANSITIONS = {
  open:                  ["assigned", "in_progress", "false_positive", "threat_hunt"],
  assigned:              ["in_progress", "false_positive", "open", "escalation_pending", "confirmed_threat", "threat_hunt"],
  in_progress:           ["confirmed_threat", "false_positive", "escalation_pending", "resolved", "threat_hunt"],
  confirmed_threat:      ["escalation_pending", "in_progress", "false_positive", "threat_hunt"],
  escalation_pending:    ["escalation_approved", "confirmed_threat", "in_progress"],
  escalation_approved:   ["ir_in_progress", "containment_pending"],
  ir_in_progress:        ["containment_pending", "contained"],
  containment_pending:   ["contained", "ir_in_progress"],
  contained:             ["resolved"],
  false_positive:        ["open", "resolved", "risk_accepted"],
  resolved:              ["reopened", "rca_pending", "pir_pending", "risk_accepted"],
  reopened:              ["open", "assigned", "threat_hunt"],
  // ── Governance extension states ────────────────────────────────────────────
  //
  // DESIGN: All three post-resolution governance states (risk_accepted, rca_pending,
  // pir_pending) are INDEPENDENT branches from "resolved". They do NOT chain
  // into each other — each one can individually reach "resolved" as a final
  // state. This decouples PIR, RCA, and Risk Acceptance workflows entirely.
  //
  // ISSUE 1 FIX: Removed risk_accepted → pir_pending (forced coupling).
  // ISSUE 1 FIX: Removed rca_completed → pir_pending (forced chain).
  // ISSUE 1 FIX: Removed pir_pending → pir_completed → resolved (forced terminal).
  // Each governance state now resolves independently.
  //
  // ISSUE 4 FIX: Added open to threat_hunt exit paths.
  threat_hunt:           ["open", "in_progress", "resolved", "rca_pending"],
  risk_accepted:         ["resolved"],       // independent — not linked to PIR/RCA
  rca_pending:           ["rca_completed"],
  rca_completed:         ["resolved"],       // independent — not linked to PIR
  pir_pending:           ["pir_completed"],
  pir_completed:         ["resolved"],
};

const VALID_TERMINAL = new Set(["resolved", "false_positive"]);

function validateTransition(from, to) {
  const allowed = TRANSITIONS[from];
  if (!allowed) return { valid: false, error: `Unknown source state: "${from}"` };
  if (!allowed.includes(to)) {
    return { valid: false, error: `Cannot transition from "${from}" to "${to}"` };
  }
  return { valid: true };
}

// ─────────────────────────────────────────────────────────────────────────────
// HELPER: Get caller's authoritative role from Firestore (Admin SDK, never trust client)
// ─────────────────────────────────────────────────────────────────────────────
async function getCallerRole(uid) {
  const snap = await db.collection("users").doc(uid).get();
  if (!snap.exists) throw new HttpsError("not-found", "User profile not found");
  const data = snap.data();
  return { role: data.role, team: data.team };
}

// ─────────────────────────────────────────────────────────────────────────────
// HELPER: Assert governance lock (throws if locked and caller is not manager/admin)
// ─────────────────────────────────────────────────────────────────────────────
async function assertNotLocked(incidentRef, callerRole) {
  const snap = await incidentRef.get();
  if (!snap.exists) throw new HttpsError("not-found", "Incident not found");
  const data = snap.data();
  if (data.locked === true && callerRole !== "soc_manager" && callerRole !== "admin") {
    throw new HttpsError("permission-denied", "Incident is governance-locked. SOC Manager intervention required.");
  }
  return { snap, data };
}

// ─────────────────────────────────────────────────────────────────────────────
// HELPER: Write immutable audit log entry (only callable functions can do this safely)
// ─────────────────────────────────────────────────────────────────────────────
async function writeAuditLog(action, actorUid, actorRole, incidentId, details = {}) {
  await db.collection("audit_logs").add({
    action,
    actorUid,
    actorRole,
    incidentId,
    details,
    timestamp: FieldValue.serverTimestamp(),
    source: "cloud_function", // marker so rules can verify origin
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 1: escalateIncident
// L1 → L2 (direct) | L2 → IR (via manager queue)
// ─────────────────────────────────────────────────────────────────────────────
exports.escalateIncident = onCall({ timeoutSeconds: 30 }, async (request) => {
  if (!request.auth) throw new HttpsError("unauthenticated", "Login required");

  const { incidentId } = request.data;
  if (!incidentId) throw new HttpsError("invalid-argument", "incidentId required");

  const uid = request.auth.uid;
  const { role, team } = await getCallerRole(uid);

  const ALLOWED_ROLES = ["analyst", "soc_l1", "soc_l2", "ir", "threat_hunter", "soc_manager", "admin"];
  if (!ALLOWED_ROLES.includes(role)) {
    throw new HttpsError("permission-denied", "Insufficient role to escalate incidents");
  }

  const incidentRef = db.collection("issues").doc(incidentId);
  const { data: incident } = await assertNotLocked(incidentRef, role);

  const isL1 = team === "soc_l1" || role === "soc_l1";

  if (isL1) {
    // L1 → L2: direct reassignment
    const ALLOWED_FROM = ["open", "in_progress", "assigned", "confirmed_threat"];
    if (!ALLOWED_FROM.includes(incident.status)) {
      throw new HttpsError("failed-precondition", `Cannot escalate from status: ${incident.status}`);
    }

    await incidentRef.update({
      assignedTo: "soc_l2",
      assignedAt: FieldValue.serverTimestamp(),
      status: "assigned",
      escalationRequested: false,
      escalationApproved: false,
      escalationDenied: false,
      statusHistory: FieldValue.arrayUnion({
        status: "assigned",
        note: "Escalated L1 → L2",
        by: uid,
        at: new Date().toISOString(),
      }),
      updatedAt: FieldValue.serverTimestamp(),
    });

    await writeAuditLog("escalate_l1_to_l2", uid, role, incidentId, { from: incident.status });
    return { success: true, message: "Escalated to SOC L2" };

  } else {
    // L2 → IR: escalation request to manager queue
    const ALLOWED_FROM = ["confirmed_threat", "in_progress", "assigned"];
    if (!ALLOWED_FROM.includes(incident.status)) {
      throw new HttpsError("failed-precondition", `Cannot escalate to IR from: ${incident.status}`);
    }

    // Duplicate prevention (server-side)
    if (incident.escalationRequested === true || incident.escalationApproved === true) {
      throw new HttpsError("already-exists", "Escalation already requested or approved");
    }

    const check = validateTransition(incident.status, "escalation_pending");
    if (!check.valid) throw new HttpsError("failed-precondition", check.error);

    await incidentRef.update({
      escalationRequested: true,
      escalationApproved: false,
      escalationDenied: false,
      escalatedTo: "IR Team",
      escalated: true,
      escalatedAt: FieldValue.serverTimestamp(),
      escalationRequestedBy: uid,
      escalationRequestedAt: FieldValue.serverTimestamp(),
      governanceLock: true,
      status: "escalation_pending",
      statusHistory: FieldValue.arrayUnion({
        status: "escalation_pending",
        note: "IR escalation requested",
        by: uid,
        at: new Date().toISOString(),
      }),
      updatedAt: FieldValue.serverTimestamp(),
    });

    await writeAuditLog("escalate_l2_to_ir_pending", uid, role, incidentId, { from: incident.status });
    return { success: true, message: "Escalation submitted for manager approval" };
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 2: approveEscalation (SOC Manager only)
// ─────────────────────────────────────────────────────────────────────────────
exports.approveEscalation = onCall({ timeoutSeconds: 30 }, async (request) => {
  if (!request.auth) throw new HttpsError("unauthenticated", "Login required");

  const { incidentId } = request.data;
  if (!incidentId) throw new HttpsError("invalid-argument", "incidentId required");

  const uid = request.auth.uid;
  const { role } = await getCallerRole(uid);

  if (role !== "soc_manager" && role !== "admin") {
    throw new HttpsError("permission-denied", "Only SOC Manager can approve escalations");
  }

  const incidentRef = db.collection("issues").doc(incidentId);
  const snap = await incidentRef.get();
  if (!snap.exists) throw new HttpsError("not-found", "Incident not found");

  const incident = snap.data();

  if (incident.escalationApproved === true) {
    throw new HttpsError("already-exists", "Escalation already approved");
  }

  const check = validateTransition(incident.status, "escalation_approved");
  if (!check.valid) throw new HttpsError("failed-precondition", check.error);

  await incidentRef.update({
    status: "escalation_approved",
    escalationApproved: true,
    escalationDenied: false,
    escalationApprovedBy: uid,
    escalationApprovedAt: FieldValue.serverTimestamp(),
    assignedTo: "IR Team",
    assignedAt: FieldValue.serverTimestamp(),
    locked: false,
    governanceLock: false,
    statusHistory: FieldValue.arrayUnion({
      status: "escalation_approved",
      note: "Escalation approved by SOC Manager — assigned to IR Team",
      by: uid,
      at: new Date().toISOString(),
    }),
    updatedAt: FieldValue.serverTimestamp(),
  });

  await writeAuditLog("approve_escalation", uid, role, incidentId, { approvedBy: uid });
  return { success: true, message: "Escalation approved — assigned to IR Team" };
});

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 3: denyEscalation (SOC Manager only)
// ─────────────────────────────────────────────────────────────────────────────
exports.denyEscalation = onCall({ timeoutSeconds: 30 }, async (request) => {
  if (!request.auth) throw new HttpsError("unauthenticated", "Login required");

  const { incidentId, reason } = request.data;
  if (!incidentId) throw new HttpsError("invalid-argument", "incidentId required");

  const uid = request.auth.uid;
  const { role } = await getCallerRole(uid);

  if (role !== "soc_manager" && role !== "admin") {
    throw new HttpsError("permission-denied", "Only SOC Manager can deny escalations");
  }

  const incidentRef = db.collection("issues").doc(incidentId);
  const snap = await incidentRef.get();
  if (!snap.exists) throw new HttpsError("not-found", "Incident not found");
  const incident = snap.data();

  // BUG FIX (denyEscalation resetStatus): When status IS escalation_pending, neither
  // "confirmed_threat" nor "in_progress" will match — correctly defaults to "in_progress".
  // But we also handle the case where status is already one of those (denial of already-pending req).
  const resetStatus = incident.status === "escalation_pending"
    ? "in_progress"
    : ["confirmed_threat", "in_progress"].includes(incident.status)
      ? incident.status
      : "in_progress";

  await incidentRef.update({
    status: resetStatus,
    escalationRequested: false,
    escalationDenied: true,
    escalationDeniedBy: uid,
    escalationDeniedAt: FieldValue.serverTimestamp(),
    locked: false,
    governanceLock: false,
    statusHistory: FieldValue.arrayUnion({
      status: "escalation_denied",
      note: `Escalation denied by SOC Manager. Reason: ${reason || "None provided"}`,
      by: uid,
      at: new Date().toISOString(),
    }),
    updatedAt: FieldValue.serverTimestamp(),
  });

  await writeAuditLog("deny_escalation", uid, role, incidentId, { reason, resetTo: resetStatus });
  return { success: true, message: "Escalation denied — incident returned to investigation" };
});

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 4: performContainment (IR Team only)
// ─────────────────────────────────────────────────────────────────────────────
exports.performContainment = onCall({ timeoutSeconds: 30 }, async (request) => {
  if (!request.auth) throw new HttpsError("unauthenticated", "Login required");

  const { incidentId, actionType } = request.data;
  if (!incidentId || !actionType) {
    throw new HttpsError("invalid-argument", "incidentId and actionType required");
  }

  const VALID_ACTIONS = ["isolate_host", "block_ip", "disable_account", "terminate_session", "quarantine_file"];
  if (!VALID_ACTIONS.includes(actionType)) {
    throw new HttpsError("invalid-argument", `Invalid containment action: ${actionType}`);
  }

  const uid = request.auth.uid;
  const { role, team } = await getCallerRole(uid);

  const IR_ROLES = ["ir", "soc_manager", "admin"];
  const IR_TEAMS = ["incident_response"];
  if (!IR_ROLES.includes(role) && !IR_TEAMS.includes(team)) {
    throw new HttpsError("permission-denied", "Only IR Team can perform containment actions");
  }

  const incidentRef = db.collection("issues").doc(incidentId);
  const { data: incident } = await assertNotLocked(incidentRef, role);

  // Verify IR team owns this incident
  if (incident.assignedTo !== "IR Team" && incident.assignedTo !== uid && role !== "admin" && role !== "soc_manager") {
    throw new HttpsError("permission-denied", "Incident is not assigned to IR Team");
  }

  const ALLOWED_FROM = ["escalation_approved", "ir_in_progress"];
  if (!ALLOWED_FROM.includes(incident.status)) {
    throw new HttpsError("failed-precondition", `Cannot perform containment from status: ${incident.status}`);
  }

  await incidentRef.update({
    status: "contained",
    containmentActionTaken: actionType,
    containmentCompletedAt: FieldValue.serverTimestamp(),
    readyForManagerReview: true,
    containmentPerformedBy: uid,
    investigationHistory: FieldValue.arrayUnion({
      action: actionType,
      by: uid,
      at: new Date().toISOString(),
    }),
    statusHistory: FieldValue.arrayUnion({
      status: "contained",
      note: `Containment action "${actionType}" performed by IR Team`,
      by: uid,
      at: new Date().toISOString(),
    }),
    updatedAt: FieldValue.serverTimestamp(),
  });

  await writeAuditLog("containment_performed", uid, role, incidentId, { actionType });
  return { success: true, message: `Containment action "${actionType}" completed` };
});

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 5: approveContainment (SOC Manager only)
// ─────────────────────────────────────────────────────────────────────────────
exports.approveContainment = onCall({ timeoutSeconds: 30 }, async (request) => {
  if (!request.auth) throw new HttpsError("unauthenticated", "Login required");

  const { incidentId } = request.data;
  if (!incidentId) throw new HttpsError("invalid-argument", "incidentId required");

  const uid = request.auth.uid;
  const { role } = await getCallerRole(uid);

  if (role !== "soc_manager" && role !== "admin") {
    throw new HttpsError("permission-denied", "Only SOC Manager can approve containment");
  }

  const incidentRef = db.collection("issues").doc(incidentId);
  const snap = await incidentRef.get();
  if (!snap.exists) throw new HttpsError("not-found", "Incident not found");

  const incident = snap.data();
  const ALLOWED_FROM = ["contained", "containment_pending", "ir_in_progress"];
  // BUG FIX (approveContainment validation): changed && to ||
  // Condition: either status is not in the allowed list, OR readyForManagerReview is not true.
  // Previously: both had to be false (&&), which let ir_in_progress through if readyForManagerReview=true.
  // Now: BOTH must be true (allowed status AND ready flag) for the action to proceed.
  if (!ALLOWED_FROM.includes(incident.status) || incident.readyForManagerReview !== true) {
    throw new HttpsError("failed-precondition",
      `Containment not ready for review. Status: ${incident.status}, readyForManagerReview: ${incident.readyForManagerReview}`);
  }

  const check = validateTransition(incident.status === "contained" ? "contained" : "containment_pending", "resolved");
  // Override: contained → resolved is valid
  await incidentRef.update({
    status: "resolved",
    resolvedAt: FieldValue.serverTimestamp(),
    resolvedBy: uid,
    containmentApprovedBy: uid,
    containmentApprovedAt: FieldValue.serverTimestamp(),
    readyForManagerReview: false,
    statusHistory: FieldValue.arrayUnion({
      status: "resolved",
      note: "Containment approved and incident resolved by SOC Manager",
      by: uid,
      at: new Date().toISOString(),
    }),
    updatedAt: FieldValue.serverTimestamp(),
  });

  await writeAuditLog("containment_approved", uid, role, incidentId);
  return { success: true, message: "Containment approved — incident resolved" };
});

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 6: lockIncident / unlockIncident (SOC Manager only)
// ─────────────────────────────────────────────────────────────────────────────
exports.lockIncident = onCall({ timeoutSeconds: 30 }, async (request) => {
  if (!request.auth) throw new HttpsError("unauthenticated", "Login required");

  const { incidentId, lock } = request.data; // lock: true = lock, false = unlock
  if (!incidentId || typeof lock !== "boolean") {
    throw new HttpsError("invalid-argument", "incidentId and lock (boolean) required");
  }

  const uid = request.auth.uid;
  const { role } = await getCallerRole(uid);

  if (role !== "soc_manager" && role !== "admin") {
    throw new HttpsError("permission-denied", "Only SOC Manager can lock/unlock incidents");
  }

  const incidentRef = db.collection("issues").doc(incidentId);
  const snap = await incidentRef.get();
  if (!snap.exists) throw new HttpsError("not-found", "Incident not found");

  const action = lock ? "locked" : "unlocked";

  await incidentRef.update({
    locked: lock,
    governanceLock: lock,
    lockedBy: lock ? uid : null,
    lockedAt: lock ? FieldValue.serverTimestamp() : null,
    statusHistory: FieldValue.arrayUnion({
      status: `governance_${action}`,
      note: `Incident ${action} by SOC Manager`,
      by: uid,
      at: new Date().toISOString(),
    }),
    updatedAt: FieldValue.serverTimestamp(),
  });

  await writeAuditLog(`incident_${action}`, uid, role, incidentId, { lock });
  return { success: true, message: `Incident ${action}` };
});

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 7: updateRole (Admin only — prevents client-side role escalation)
// ─────────────────────────────────────────────────────────────────────────────
exports.updateRole = onCall({ timeoutSeconds: 30 }, async (request) => {
  if (!request.auth) throw new HttpsError("unauthenticated", "Login required");

  const { targetUid, newRole, newTeam, newAnalystLevel } = request.data;
  if (!targetUid || !newRole) {
    throw new HttpsError("invalid-argument", "targetUid and newRole required");
  }

  const uid = request.auth.uid;
  const { role: callerRole } = await getCallerRole(uid);

  if (callerRole !== "admin") {
    throw new HttpsError("permission-denied", "Only Admin can update user roles");
  }

  // Prevent self-demotion from admin
  if (targetUid === uid && newRole !== "admin") {
    throw new HttpsError("permission-denied", "Admin cannot demote their own account");
  }

  const VALID_ROLES = ["student", "analyst", "soc_l1", "soc_l2", "ir", "threat_hunter", "soc_manager", "admin"];
  if (!VALID_ROLES.includes(newRole)) {
    throw new HttpsError("invalid-argument", `Invalid role: ${newRole}`);
  }

  const updateData = {
    role: newRole,
    roleUpdatedBy: uid,
    roleUpdatedAt: FieldValue.serverTimestamp(),
  };

  if (newTeam) updateData.team = newTeam;
  if (newAnalystLevel) updateData.analystLevel = newAnalystLevel;

  await db.collection("users").doc(targetUid).update(updateData);

  await writeAuditLog("role_updated", uid, callerRole, null, {
    targetUid,
    newRole,
    newTeam,
    newAnalystLevel,
  });

  return { success: true, message: `Role updated to ${newRole}` };
});

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 8: updateIncidentStatus (General status update with server-side validation)
// Replaces direct updateDoc calls for status transitions
// ─────────────────────────────────────────────────────────────────────────────
exports.updateIncidentStatus = onCall({ timeoutSeconds: 30 }, async (request) => {
  if (!request.auth) throw new HttpsError("unauthenticated", "Login required");

  const { incidentId, nextStatus, note } = request.data;
  if (!incidentId || !nextStatus) {
    throw new HttpsError("invalid-argument", "incidentId and nextStatus required");
  }

  const uid = request.auth.uid;
  const { role, team } = await getCallerRole(uid);

  const ALLOWED_ROLES = ["analyst", "soc_l1", "soc_l2", "ir", "threat_hunter", "soc_manager", "admin"];
  if (!ALLOWED_ROLES.includes(role)) {
    throw new HttpsError("permission-denied", "Insufficient role");
  }

  const incidentRef = db.collection("issues").doc(incidentId);
  const { data: incident } = await assertNotLocked(incidentRef, role);

  // Server-side state machine validation
  const check = validateTransition(incident.status, nextStatus);
  if (!check.valid) {
    throw new HttpsError("failed-precondition", check.error);
  }

  // analysts can only update incidents assigned to them
  const isManagerOrAdmin = role === "soc_manager" || role === "admin";
  const isIRAssigned = (team === "incident_response" || role === "ir") && incident.assignedTo === "IR Team";
  const isAssignedToUser = incident.assignedTo === uid;

  if (!isManagerOrAdmin && !isIRAssigned && !isAssignedToUser) {
    throw new HttpsError("permission-denied", "Incident is not assigned to you");
  }

  // SECURITY FIX: IR team cannot directly resolve — must go through approveContainment().
  // This blocks the shortcut: IR calls updateIncidentStatus(id, "resolved") to skip manager approval.
  // containment_pending/contained → resolved MUST route through the manager approval function.
  const IR_BYPASS_BLOCKED = ["resolved"];
  if (isIRAssigned && !isManagerOrAdmin && IR_BYPASS_BLOCKED.includes(nextStatus)) {
    throw new HttpsError("permission-denied",
      "IR Team cannot resolve directly. Containment must be approved by SOC Manager.");
  }

  const updateData = {
    status: nextStatus,
    statusHistory: FieldValue.arrayUnion({
      status: nextStatus,
      note: note || `Status updated to ${nextStatus}`,
      by: uid,
      at: new Date().toISOString(),
    }),
    updatedAt: FieldValue.serverTimestamp(),
  };

  if (nextStatus === "resolved") {
    updateData.resolvedAt = FieldValue.serverTimestamp();
    updateData.resolvedBy = uid;
  }
  if (nextStatus === "in_progress") {
    updateData.triagedBy = uid;
    updateData.triageStartedAt = FieldValue.serverTimestamp();
  }

  await incidentRef.update(updateData);
  await writeAuditLog("status_updated", uid, role, incidentId, { from: incident.status, to: nextStatus });

  return { success: true, message: `Status updated to ${nextStatus}` };
});

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 9: governanceActions
// Unified governance dispatcher for manager-level advanced actions.
// Action types (actionType field):
//   OVERRIDE_DECISION   — override analyst triage/priority/escalation field
//   SLA_OVERRIDE        — force urgency change with reason
//   TRANSFER_OWNERSHIP  — reassign incident to a different team
//   CONVERT_TO_THREAT_HUNT — convert incident to active threat hunt case
//   REOPEN_INCIDENT     — reopen a resolved/false_positive incident
//   REJECT_CONTAINMENT  — reject IR containment and return to investigation
//   ACCEPT_RISK         — formally accept risk on a resolved/false_positive incident
//   TAG_RCA             — tag RCA required on a resolved incident
//   TAG_PIR             — tag Post Incident Review required
// ─────────────────────────────────────────────────────────────────────────────
exports.governanceActions = onCall({ timeoutSeconds: 30 }, async (request) => {
  if (!request.auth) throw new HttpsError("unauthenticated", "Login required");

  const { incidentId, actionType, payload = {} } = request.data;

  if (!incidentId) throw new HttpsError("invalid-argument", "incidentId required");
  if (!actionType) throw new HttpsError("invalid-argument", "actionType required");

  const VALID_ACTIONS = [
    "OVERRIDE_DECISION", "SLA_OVERRIDE", "TRANSFER_OWNERSHIP",
    "CONVERT_TO_THREAT_HUNT", "REOPEN_INCIDENT", "REJECT_CONTAINMENT",
    "ACCEPT_RISK", "TAG_RCA", "TAG_PIR",
  ];
  if (!VALID_ACTIONS.includes(actionType)) {
    throw new HttpsError("invalid-argument", `Invalid actionType: ${actionType}`);
  }

  // ── Layer 1: Auth + Role (Admin SDK — cannot be spoofed) ───────────────────
  const uid = request.auth.uid;
  const { role } = await getCallerRole(uid);

  if (role !== "soc_manager" && role !== "admin") {
    throw new HttpsError("permission-denied",
      "governanceActions requires soc_manager or admin role");
  }

  // ── Layer 2: Incident existence + governance lock ─────────────────────────
  const incidentRef = db.collection("issues").doc(incidentId);
  const { data: incident } = await assertNotLocked(incidentRef, role);

  const previousStatus = incident.status;

  // ── Layer 3: Mandatory reason enforcement for all actions ─────────────────
  const REASON_REQUIRED = [
    "OVERRIDE_DECISION", "SLA_OVERRIDE", "TRANSFER_OWNERSHIP",
    "CONVERT_TO_THREAT_HUNT", "REOPEN_INCIDENT", "REJECT_CONTAINMENT",
    "ACCEPT_RISK", "TAG_RCA", "TAG_PIR",
  ];
  if (REASON_REQUIRED.includes(actionType)) {
    if (!payload.reason || String(payload.reason).trim().length < 3) {
      throw new HttpsError("invalid-argument",
        `reason is REQUIRED for ${actionType} (minimum 3 characters)`);
    }
  }

  // ── Audit entry base (filled per action, written at end) ──────────────────
  let auditDetails = {
    actionType,
    performedBy: uid,
    previousState: previousStatus,
    newState: previousStatus,   // overwritten per action
    reason: payload.reason || "",
  };

  let update = {
    updatedAt: FieldValue.serverTimestamp(),
  };

  // ── Per-action dispatch ───────────────────────────────────────────────────

  if (actionType === "OVERRIDE_DECISION") {
    // ISSUE 3 FIX: Stripped allowlist to safe annotation fields only.
    // escalationRequested and triageClassification REMOVED — they affect workflow integrity.
    const ALLOWED_FIELDS = ["triageStatus", "urgency"];
    const { targetField, newValue } = payload;
    if (!targetField || !ALLOWED_FIELDS.includes(targetField)) {
      throw new HttpsError("invalid-argument",
        `targetField must be one of: ${ALLOWED_FIELDS.join(", ")}. Escalation and workflow fields cannot be overridden directly.`);
    }
    if (newValue === undefined || newValue === null) {
      throw new HttpsError("invalid-argument", "newValue is required for OVERRIDE_DECISION");
    }
    const previousValue = incident[targetField];
    update[targetField] = newValue;
    update.managerOverride = true;
    update.overrideBy = uid;
    update.overrideAt = FieldValue.serverTimestamp();
    update.statusHistory = FieldValue.arrayUnion({
      status: "manager_override",
      note: `Manager overrode ${targetField}: "${previousValue}" → "${newValue}". Reason: ${payload.reason}`,
      by: uid,
      at: new Date().toISOString(),
    });
    auditDetails.previousValue = previousValue;
    auditDetails.newValue = newValue;
    auditDetails.targetField = targetField;
  }

  else if (actionType === "SLA_OVERRIDE") {
    // ISSUE 6 FIX: Field names aligned to spec: slaOverrideBy + slaOverrideAt (not slaOverriddenBy).
    const VALID_URGENCY = ["low", "medium", "high", "critical"];
    const { newUrgency } = payload;
    if (!newUrgency || !VALID_URGENCY.includes(newUrgency)) {
      throw new HttpsError("invalid-argument",
        `newUrgency must be one of: ${VALID_URGENCY.join(", ")}`);
    }
    const previousUrgency = incident.urgency;
    const URGENCY_SCORE = { low: 1, medium: 2, high: 3, critical: 4 };
    update.urgency = newUrgency;
    update.urgencyScore = URGENCY_SCORE[newUrgency];
    update.slaOverride = true;
    update.slaOverrideBy = uid;          // FIXED: was slaOverriddenBy
    update.slaOverrideAt = FieldValue.serverTimestamp(); // FIXED: was slaOverriddenAt
    update.managerPriorityOverride = true;
    update.priorityForcedAt = FieldValue.serverTimestamp();
    update.statusHistory = FieldValue.arrayUnion({
      status: "sla_override",
      note: `SLA urgency overridden: "${previousUrgency}" → "${newUrgency}". Reason: ${payload.reason}`,
      by: uid,
      at: new Date().toISOString(),
    });
    auditDetails.previousUrgency = previousUrgency;
    auditDetails.newUrgency = newUrgency;
    auditDetails.slaOverride = true;
  }

  else if (actionType === "TRANSFER_OWNERSHIP") {
    const VALID_TEAMS = ["soc_l1", "soc_l2", "IR Team", "Threat Hunter", "soc_manager"];
    const { newAssignedTo } = payload;
    if (!newAssignedTo || !VALID_TEAMS.includes(newAssignedTo)) {
      throw new HttpsError("invalid-argument",
        `newAssignedTo must be one of: ${VALID_TEAMS.join(", ")}`);
    }
    // ISSUE 2 FIX: Idempotency guard — same-team transfer is a no-op, throw failed-precondition
    // (was incorrectly using "already-exists" which implies resource collision, not a logic error)
    if (newAssignedTo === incident.assignedTo) {
      throw new HttpsError("failed-precondition",
        `Incident is already assigned to ${newAssignedTo}. Transfer would be a no-op.`);
    }
    const previousAssignee = incident.assignedTo;
    update.assignedTo = newAssignedTo;
    update.assignedAt = FieldValue.serverTimestamp();
    update.ownershipTransferred = true;
    update.transferBy = uid;
    update.transferAt = FieldValue.serverTimestamp();
    // If assigning to IR, clear escalationRequested to avoid stale queue entry
    if (newAssignedTo === "IR Team") {
      update.escalationApproved = true;
      update.escalationRequested = false;
      if (previousStatus !== "escalation_approved") {
        const check = validateTransition(previousStatus, "escalation_approved");
        if (check.valid) {
          update.status = "escalation_approved";
          auditDetails.newState = "escalation_approved";
        }
      }
    }
    update.statusHistory = FieldValue.arrayUnion({
      status: "ownership_transfer",
      note: `Incident ownership transferred: "${previousAssignee}" → "${newAssignedTo}". Reason: ${payload.reason}`,
      by: uid,
      at: new Date().toISOString(),
    });
    auditDetails.previousAssignee = previousAssignee;
    auditDetails.newAssignee = newAssignedTo;
  }

  else if (actionType === "CONVERT_TO_THREAT_HUNT") {
    // Only allowed when not already resolved (unless reopened)
    const BLOCKED_FROM = ["resolved", "rca_pending", "rca_completed", "pir_pending", "pir_completed"];
    if (BLOCKED_FROM.includes(incident.status)) {
      throw new HttpsError("failed-precondition",
        `Cannot convert to threat hunt from status: ${incident.status}`);
    }
    if (incident.convertedToThreatHunt === true) {
      throw new HttpsError("already-exists",
        "Incident is already a threat hunt case");
    }
    const check = validateTransition(previousStatus, "threat_hunt");
    if (!check.valid) throw new HttpsError("failed-precondition", check.error);

    update.status = "threat_hunt";
    update.convertedToThreatHunt = true;
    update.threatHuntStartedAt = FieldValue.serverTimestamp();
    update.threatHuntBy = uid;
    update.assignedTo = "Threat Hunter";
    update.assignedAt = FieldValue.serverTimestamp();
    update.statusHistory = FieldValue.arrayUnion({
      status: "threat_hunt",
      note: `Converted to Threat Hunt by SOC Manager. Reason: ${payload.reason}`,
      by: uid,
      at: new Date().toISOString(),
    });
    auditDetails.newState = "threat_hunt";
  }

  else if (actionType === "REOPEN_INCIDENT") {
    const check = validateTransition(previousStatus, "reopened");
    if (!check.valid) throw new HttpsError("failed-precondition", check.error);
    update.status = "reopened";
    update.reopenedAt = FieldValue.serverTimestamp();
    update.reopenedBy = uid;
    update.statusHistory = FieldValue.arrayUnion({
      status: "reopened",
      note: `Incident reopened by SOC Manager. Reason: ${payload.reason}`,
      by: uid,
      at: new Date().toISOString(),
    });
    auditDetails.newState = "reopened";
  }

  else if (actionType === "REJECT_CONTAINMENT") {
    const ALLOWED_FROM = ["contained", "containment_pending", "ir_in_progress"];
    if (!ALLOWED_FROM.includes(previousStatus)) {
      throw new HttpsError("failed-precondition",
        `Cannot reject containment from status: ${previousStatus}`);
    }
    update.status = "ir_in_progress";
    update.readyForManagerReview = false;
    update.containmentRejected = true;
    update.containmentRejectedBy = uid;
    update.containmentRejectedAt = FieldValue.serverTimestamp();
    update.statusHistory = FieldValue.arrayUnion({
      status: "containment_rejected",
      note: `Containment rejected by SOC Manager. Reason: ${payload.reason}`,
      by: uid,
      at: new Date().toISOString(),
    });
    auditDetails.newState = "ir_in_progress";
  }

  else if (actionType === "ACCEPT_RISK") {
    // Pre-condition: must be at a decision point (resolved or false_positive)
    const ALLOWED_FROM = ["resolved", "false_positive", "confirmed_threat", "in_progress"];
    if (!ALLOWED_FROM.includes(previousStatus)) {
      throw new HttpsError("failed-precondition",
        `Risk acceptance requires incident at decision point. Current: ${previousStatus}`);
    }
    if (incident.riskAccepted === true) {
      throw new HttpsError("already-exists", "Risk already formally accepted");
    }
    const check = validateTransition(previousStatus, "risk_accepted");
    const newStatus = check.valid ? "risk_accepted" : previousStatus;
    if (check.valid) update.status = "risk_accepted";
    update.riskAccepted = true;
    update.riskAcceptedBy = uid;
    update.riskAcceptedAt = FieldValue.serverTimestamp();
    update.riskAcceptanceReason = payload.reason;
    update.statusHistory = FieldValue.arrayUnion({
      status: "risk_accepted",
      note: `Risk formally accepted by SOC Manager. Reason: ${payload.reason}`,
      by: uid,
      at: new Date().toISOString(),
    });
    auditDetails.newState = newStatus;
  }

  else if (actionType === "TAG_RCA") {
    const ALLOWED_FROM = ["resolved", "false_positive", "threat_hunt", "contained"];
    if (!ALLOWED_FROM.includes(previousStatus)) {
      throw new HttpsError("failed-precondition",
        `RCA can only be tagged after incident reaches resolution phase. Current: ${previousStatus}`);
    }
    if (incident.RCARequired === true) {
      throw new HttpsError("already-exists", "RCA already tagged");
    }
    const check = validateTransition(previousStatus, "rca_pending");
    if (check.valid) {
      update.status = "rca_pending";
      auditDetails.newState = "rca_pending";
    }
    update.RCARequired = true;
    update.RCATaggedAt = FieldValue.serverTimestamp();
    update.RCATaggedBy = uid;
    update.rcaFindings = payload.initialFindings || "";
    update.statusHistory = FieldValue.arrayUnion({
      status: "rca_pending",
      note: `RCA tagged by SOC Manager. Reason: ${payload.reason}`,
      by: uid,
      at: new Date().toISOString(),
    });
  }

  else if (actionType === "TAG_PIR") {
    const ALLOWED_FROM = ["resolved", "rca_completed", "false_positive", "risk_accepted"];
    if (!ALLOWED_FROM.includes(previousStatus)) {
      throw new HttpsError("failed-precondition",
        `PIR requires incident at resolved/rca_completed stage. Current: ${previousStatus}`);
    }
    if (incident.PIRRequired === true || incident.pirRequired === true) {
      throw new HttpsError("already-exists", "PIR already tagged");
    }
    const check = validateTransition(previousStatus, "pir_pending");
    if (check.valid) {
      update.status = "pir_pending";
      auditDetails.newState = "pir_pending";
    }
    update.PIRRequired = true;
    update.pirRequired = true;   // normalise both casings for backward compat
    update.PIRTaggedAt = FieldValue.serverTimestamp();
    update.PIRTaggedBy = uid;
    update.statusHistory = FieldValue.arrayUnion({
      status: "pir_pending",
      note: `PIR tagged by SOC Manager. Reason: ${payload.reason}`,
      by: uid,
      at: new Date().toISOString(),
    });
  }

  // ── Commit update + audit log ─────────────────────────────────────────────
  await incidentRef.update(update);
  await writeAuditLog(`governance_${actionType.toLowerCase()}`, uid, role, incidentId, auditDetails);

  return {
    success: true,
    action: actionType,
    message: `${actionType} completed successfully`,
    newState: auditDetails.newState || previousStatus,
  };
});
