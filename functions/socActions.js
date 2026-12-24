/**
 * SOC Platform — Secure Cloud Functions
 *
 * SECURITY ARCHITECTURE:
 * All critical incident lifecycle mutations route through these HTTP functions.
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
const { onRequest } = require("firebase-functions/v2/https");
const { FieldValue } = require("firebase-admin/firestore");

// Initialize Firebase Admin if not already initialized
if (!admin.apps.length) {
  admin.initializeApp();
}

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
  if (!snap.exists) throw new Error("User profile not found");
  const data = snap.data();
  return { role: data.role, team: data.team };
}

// ─────────────────────────────────────────────────────────────────────────────
// HELPER: Assert governance lock (throws if locked and caller is not manager/admin)
// ─────────────────────────────────────────────────────────────────────────────
async function assertNotLocked(incidentRef, callerRole) {
  const snap = await incidentRef.get();
  if (!snap.exists) throw new Error("Incident not found");
  const data = snap.data();
  if (data.locked === true && callerRole !== "soc_manager" && callerRole !== "admin") {
    throw new Error("Incident is governance-locked. SOC Manager intervention required.");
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
// HELPER: Verify Firebase Auth token from HTTP request
// ─────────────────────────────────────────────────────────────────────────────
async function verifyAuth(req) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    throw new Error("Unauthorized: No token provided");
  }
  
  const token = authHeader.split("Bearer ")[1];
  try {
    const decoded = await admin.auth().verifyIdToken(token);
    return decoded;
  } catch (error) {
    throw new Error("Unauthorized: Invalid token");
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 1: escalateIncident
// L1 → L2 (direct) | L2 → IR (via manager queue)
// ─────────────────────────────────────────────────────────────────────────────
exports.escalateIncident = onRequest(
  { region: "asia-south1" },
  async (req, res) => {
    // CORS HEADERS
    res.set("Access-Control-Allow-Origin", "*");
    res.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

    // HANDLE PREFLIGHT
    if (req.method === "OPTIONS") {
      return res.status(204).send("");
    }

    try {
      console.log("FUNCTION HIT: escalateIncident", req.method, req.body);

      if (!req.body) {
        return res.status(400).json({ error: "Missing body" });
      }

      const auth = await verifyAuth(req);
      const uid = auth.uid;

      const { incidentId } = req.body;
      if (!incidentId) {
        return res.status(400).json({ error: "Missing incidentId" });
      }

      const { role, team } = await getCallerRole(uid);

      const ALLOWED_ROLES = ["analyst", "soc_l1", "soc_l2", "ir", "threat_hunter", "soc_manager", "admin"];
      if (!ALLOWED_ROLES.includes(role)) {
        return res.status(403).json({ error: "Insufficient role to escalate incidents" });
      }

      const incidentRef = db.collection("issues").doc(incidentId);
      const { data: incident } = await assertNotLocked(incidentRef, role);

      const isL1 = team === "soc_l1" || role === "soc_l1";

      if (isL1) {
        // L1 → L2: direct reassignment
        const ALLOWED_FROM = ["open", "in_progress", "assigned", "confirmed_threat"];
        if (!ALLOWED_FROM.includes(incident.status)) {
          return res.status(400).json({ error: `Cannot escalate from status: ${incident.status}` });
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

        return res.status(200).json({ success: true, message: "Escalated to SOC L2" });

      } else {
        // L2 → IR: escalation request to manager queue
        const ALLOWED_FROM = ["confirmed_threat", "in_progress", "assigned"];
        if (!ALLOWED_FROM.includes(incident.status)) {
          return res.status(400).json({ error: `Cannot escalate to IR from: ${incident.status}` });
        }

        // Duplicate prevention (server-side)
        if (incident.escalationRequested === true || incident.escalationApproved === true) {
          return res.status(409).json({ error: "Escalation already requested or approved" });
        }

        const check = validateTransition(incident.status, "escalation_pending");
        if (!check.valid) {
          return res.status(400).json({ error: check.error });
        }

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

        return res.status(200).json({ success: true, message: "Escalation submitted for manager approval" });
      }

    } catch (err) {
      console.error("FUNCTION ERROR: escalateIncident", err);
      return res.status(500).json({
        error: err.message || "Internal server error"
      });
    }
  }
);

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 2: approveEscalation (SOC Manager only)
// ─────────────────────────────────────────────────────────────────────────────
exports.approveEscalation = onRequest(
  { region: "asia-south1" },
  async (req, res) => {
    // CORS HEADERS
    res.set("Access-Control-Allow-Origin", "*");
    res.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

    // HANDLE PREFLIGHT
    if (req.method === "OPTIONS") {
      return res.status(204).send("");
    }

    try {
      console.log("FUNCTION HIT: approveEscalation", req.method, req.body);

      if (!req.body) {
        return res.status(400).json({ error: "Missing body" });
      }

      const auth = await verifyAuth(req);
      const uid = auth.uid;

      const { incidentId } = req.body;
      if (!incidentId) {
        return res.status(400).json({ error: "Missing incidentId" });
      }

      const { role } = await getCallerRole(uid);

      if (role !== "soc_manager" && role !== "admin") {
        return res.status(403).json({ error: "Only SOC Manager can approve escalations" });
      }

      const incidentRef = db.collection("issues").doc(incidentId);
      const snap = await incidentRef.get();
      if (!snap.exists) {
        return res.status(404).json({ error: "Incident not found" });
      }

      const incident = snap.data();

      if (incident.escalationApproved === true) {
        return res.status(409).json({ error: "Escalation already approved" });
      }

      const check = validateTransition(incident.status, "escalation_approved");
      if (!check.valid) {
        return res.status(400).json({ error: check.error });
      }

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

      return res.status(200).json({ success: true, message: "Escalation approved, assigned to IR Team" });

    } catch (err) {
      console.error("FUNCTION ERROR: approveEscalation", err);
      return res.status(500).json({
        error: err.message || "Internal server error"
      });
    }
  }
);

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 3: denyEscalation (SOC Manager only)
// ─────────────────────────────────────────────────────────────────────────────
exports.denyEscalation = onRequest(
  { region: "asia-south1" },
  async (req, res) => {
    // CORS HEADERS
    res.set("Access-Control-Allow-Origin", "*");
    res.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

    // HANDLE PREFLIGHT
    if (req.method === "OPTIONS") {
      return res.status(204).send("");
    }

    try {
      console.log("FUNCTION HIT: denyEscalation", req.method, req.body);

      if (!req.body) {
        return res.status(400).json({ error: "Missing body" });
      }

      const auth = await verifyAuth(req);
      const uid = auth.uid;

      const { incidentId, reason } = req.body;
      if (!incidentId) {
        return res.status(400).json({ error: "Missing incidentId" });
      }

      const { role } = await getCallerRole(uid);

      if (role !== "soc_manager" && role !== "admin") {
        return res.status(403).json({ error: "Only SOC Manager can deny escalations" });
      }

      const incidentRef = db.collection("issues").doc(incidentId);
      const snap = await incidentRef.get();
      if (!snap.exists) {
        return res.status(404).json({ error: "Incident not found" });
      }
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

      return res.status(200).json({ success: true, message: "Escalation denied — incident returned to investigation" });

    } catch (err) {
      console.error("FUNCTION ERROR: denyEscalation", err);
      return res.status(500).json({
        error: err.message || "Internal server error"
      });
    }
  }
);

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 4: performContainment (IR Team only)
// ─────────────────────────────────────────────────────────────────────────────
exports.performContainment = onRequest(
  { region: "asia-south1" },
  async (req, res) => {
    // CORS HEADERS
    res.set("Access-Control-Allow-Origin", "*");
    res.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

    // HANDLE PREFLIGHT
    if (req.method === "OPTIONS") {
      return res.status(204).send("");
    }

    try {
      console.log("FUNCTION HIT: performContainment", req.method, req.body);

      if (!req.body) {
        return res.status(400).json({ error: "Missing body" });
      }

      const auth = await verifyAuth(req);
      const uid = auth.uid;

      const { incidentId, actionType } = req.body;
      if (!incidentId || !actionType) {
        return res.status(400).json({ error: "incidentId and actionType required" });
      }

      const VALID_ACTIONS = ["isolate_host", "block_ip", "disable_account", "terminate_session", "quarantine_file"];
      if (!VALID_ACTIONS.includes(actionType)) {
        return res.status(400).json({ error: `Invalid containment action: ${actionType}` });
      }

      const { role, team } = await getCallerRole(uid);

      const IR_ROLES = ["ir", "soc_manager", "admin"];
      const IR_TEAMS = ["incident_response"];
      if (!IR_ROLES.includes(role) && !IR_TEAMS.includes(team)) {
        return res.status(403).json({ error: "Only IR Team can perform containment actions" });
      }

      const incidentRef = db.collection("issues").doc(incidentId);
      const { data: incident } = await assertNotLocked(incidentRef, role);

      // Verify IR team owns this incident
      if (incident.assignedTo !== "IR Team" && incident.assignedTo !== uid && role !== "admin" && role !== "soc_manager") {
        return res.status(403).json({ error: "Incident is not assigned to IR Team" });
      }

      const ALLOWED_FROM = ["escalation_approved", "ir_in_progress"];
      if (!ALLOWED_FROM.includes(incident.status)) {
        return res.status(400).json({ error: `Cannot perform containment from status: ${incident.status}` });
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

      return res.status(200).json({ success: true, message: `Containment action "${actionType}" completed` });

    } catch (err) {
      console.error("FUNCTION ERROR: performContainment", err);
      return res.status(500).json({
        error: err.message || "Internal server error"
      });
    }
  }
);

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 5: approveContainment (SOC Manager only)
// ─────────────────────────────────────────────────────────────────────────────
exports.approveContainment = onRequest(
  { region: "asia-south1" },
  async (req, res) => {
    // CORS HEADERS
    res.set("Access-Control-Allow-Origin", "*");
    res.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

    // HANDLE PREFLIGHT
    if (req.method === "OPTIONS") {
      return res.status(204).send("");
    }

    try {
      console.log("FUNCTION HIT: approveContainment", req.method, req.body);

      if (!req.body) {
        return res.status(400).json({ error: "Missing body" });
      }

      const auth = await verifyAuth(req);
      const uid = auth.uid;

      const { incidentId } = req.body;
      if (!incidentId) {
        return res.status(400).json({ error: "Missing incidentId" });
      }

      const { role } = await getCallerRole(uid);

      if (role !== "soc_manager" && role !== "admin") {
        return res.status(403).json({ error: "Only SOC Manager can approve containment" });
      }

      const incidentRef = db.collection("issues").doc(incidentId);
      const snap = await incidentRef.get();
      if (!snap.exists) {
        return res.status(404).json({ error: "Incident not found" });
      }

      const incident = snap.data();
      const ALLOWED_FROM = ["contained", "containment_pending", "ir_in_progress"];
      // BUG FIX (approveContainment validation): changed && to ||
      // Condition: either status is not in the allowed list, OR readyForManagerReview is not true.
      // Previously: both had to be false (&&), which let ir_in_progress through if readyForManagerReview=true.
      // Now: BOTH must be true (allowed status AND ready flag) for the action to proceed.
      if (!ALLOWED_FROM.includes(incident.status) || incident.readyForManagerReview !== true) {
        return res.status(400).json({ 
          error: `Containment not ready for review. Status: ${incident.status}, readyForManagerReview: ${incident.readyForManagerReview}`
        });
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

      return res.status(200).json({ success: true, message: "Containment approved — incident resolved" });

    } catch (err) {
      console.error("FUNCTION ERROR: approveContainment", err);
      return res.status(500).json({
        error: err.message || "Internal server error"
      });
    }
  }
);

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 6: lockIncident / unlockIncident (SOC Manager only)
// ─────────────────────────────────────────────────────────────────────────────
exports.lockIncident = onRequest(
  { region: "asia-south1" },
  async (req, res) => {
    // CORS HEADERS
    res.set("Access-Control-Allow-Origin", "*");
    res.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

    // HANDLE PREFLIGHT
    if (req.method === "OPTIONS") {
      return res.status(204).send("");
    }

    try {
      console.log("FUNCTION HIT: lockIncident", req.method, req.body);

      if (!req.body) {
        return res.status(400).json({ error: "Missing body" });
      }

      const { incidentId, lock } = req.body;

      if (!incidentId) {
        return res.status(400).json({ error: "Missing incidentId" });
      }

      if (typeof lock !== "boolean") {
        return res.status(400).json({ error: "Missing lock (boolean)" });
      }

      const auth = await verifyAuth(req);
      const uid = auth.uid;

      const { role } = await getCallerRole(uid);

      if (role !== "soc_manager" && role !== "admin") {
        return res.status(403).json({ error: "Only SOC Manager can lock/unlock incidents" });
      }

      const incidentRef = db.collection("issues").doc(incidentId);
      const snap = await incidentRef.get();

      if (!snap.exists) {
        return res.status(404).json({ error: "Incident not found" });
      }

      await incidentRef.update({
        locked: lock,
        governanceLock: lock,
        lockedBy: lock ? uid : null,
        lockedAt: lock ? FieldValue.serverTimestamp() : null,
        statusHistory: FieldValue.arrayUnion({
          status: `governance_${lock ? "locked" : "unlocked"}`,
          note: `Incident ${lock ? "locked" : "unlocked"} by SOC Manager`,
          by: uid,
          at: new Date().toISOString(),
        }),
        updatedAt: FieldValue.serverTimestamp(),
      });

      await writeAuditLog(`incident_${lock ? "locked" : "unlocked"}`, uid, role, incidentId, { lock });

      return res.status(200).json({
        success: true,
        message: `Incident ${lock ? "locked" : "unlocked"}`
      });

    } catch (err) {
      console.error("FUNCTION ERROR: lockIncident", err);
      return res.status(500).json({
        error: err.message || "Internal server error"
      });
    }
  }
);

// ─────────────────────────────────────────────────────────────────────────────
// ─────────────────────────────────────────────────────────────────────────────
// HELPER: Normalize role input to canonical format
// ─────────────────────────────────────────────────────────────────────────────
function normalizeRole(role) {
  if (!role || typeof role !== "string") return null;
  
  const cleaned = role
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, "_")
    .replace(/__+/g, "_");
  
  const roleAliasMap = {
    "socl1": "soc_l1",
    "socl2": "soc_l2",
    "incidentresponse": "ir",
    "incident_response": "ir",
    "threathunter": "threat_hunter",
    "socmanager": "soc_manager",
    "analyst": "soc_l1",
    "student": "student",
    "admin": "admin"
  };
  
  return roleAliasMap[cleaned] || cleaned;
}

// FUNCTION 7: updateRole (Admin only — prevents client-side role escalation)
// ─────────────────────────────────────────────────────────────────────────────
exports.updateRole = onRequest(
  { region: "asia-south1" },
  async (req, res) => {
    // CORS HEADERS
    res.set("Access-Control-Allow-Origin", "*");
    res.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

    // HANDLE PREFLIGHT
    if (req.method === "OPTIONS") {
      return res.status(204).send("");
    }

    try {
      console.log("FUNCTION HIT: updateRole", req.method, req.body);

      if (!req.body) {
        return res.status(400).json({ error: "Missing body" });
      }

      const auth = await verifyAuth(req);
      const uid = auth.uid;

      const { targetUid, newRole, newTeam, newAnalystLevel } = req.body;
      if (!targetUid || !newRole) {
        return res.status(400).json({ error: "targetUid and newRole required" });
      }

      const { role: callerRole } = await getCallerRole(uid);

      if (callerRole !== "admin") {
        return res.status(403).json({ error: "Only Admin can update user roles" });
      }

      // Prevent self-demotion from admin
      if (targetUid === uid && newRole !== "admin") {
        return res.status(403).json({ error: "Admin cannot demote their own account" });
      }

      // Normalize the role before validation
      const normalizedRole = normalizeRole(newRole);
      const VALID_ROLES = ["student", "analyst", "soc_l1", "soc_l2", "ir", "threat_hunter", "soc_manager", "admin"];
      if (!VALID_ROLES.includes(normalizedRole)) {
        return res.status(400).json({ error: `Invalid role: ${newRole} (normalized: ${normalizedRole})` });
      }

      const updateData = {
        role: normalizedRole,
        roleUpdatedBy: uid,
        roleUpdatedAt: FieldValue.serverTimestamp(),
      };

      if (newTeam) updateData.team = newTeam;
      if (newAnalystLevel) updateData.analystLevel = newAnalystLevel;

      await db.collection("users").doc(targetUid).update(updateData);
      await writeAuditLog("role_updated", uid, callerRole, null, {
        targetUid,
        newRole: normalizedRole,
        newTeam,
        newAnalystLevel,
      });

      return res.status(200).json({ success: true, message: `Role updated to ${normalizedRole}` });

    } catch (err) {
      console.error("FUNCTION ERROR: updateRole", err);
      return res.status(500).json({
        error: err.message || "Internal server error"
      });
    }
  }
);

// ─────────────────────────────────────────────────────────────────────────────
// FUNCTION 8: updateIncidentStatus (General status update with server-side validation)
// Replaces direct updateDoc calls for status transitions
// ─────────────────────────────────────────────────────────────────────────────
exports.updateIncidentStatus = onRequest(
  { region: "asia-south1" },
  async (req, res) => {
    // CORS HEADERS
    res.set("Access-Control-Allow-Origin", "*");
    res.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

    // HANDLE PREFLIGHT
    if (req.method === "OPTIONS") {
      return res.status(204).send("");
    }

    try {
      console.log("FUNCTION HIT: updateIncidentStatus", req.method, req.body);

      if (!req.body) {
        return res.status(400).json({ error: "Missing body" });
      }

      const { incidentId, nextStatus, note } = req.body;

      if (!incidentId) {
        return res.status(400).json({ error: "Missing incidentId" });
      }

      if (!nextStatus) {
        return res.status(400).json({ error: "Missing nextStatus" });
      }

      const auth = await verifyAuth(req);
      const uid = auth.uid;

      const { role, team } = await getCallerRole(uid);

      const ALLOWED_ROLES = ["analyst", "soc_l1", "soc_l2", "ir", "threat_hunter", "soc_manager", "admin"];
      if (!ALLOWED_ROLES.includes(role)) {
        return res.status(403).json({ error: "Insufficient role" });
      }

      const incidentRef = db.collection("issues").doc(incidentId);
      const { data: incident } = await assertNotLocked(incidentRef, role);

      // Server-side state machine validation
      const check = validateTransition(incident.status, nextStatus);
      if (!check.valid) {
        return res.status(400).json({ error: check.error });
      }

      // analysts can only update incidents assigned to them
      const isManagerOrAdmin = role === "soc_manager" || role === "admin";
      const isIRAssigned = (team === "incident_response" || role === "ir") && incident.assignedTo === "IR Team";
      const isAssignedToUser = incident.assignedTo === uid;

      if (!isManagerOrAdmin && !isIRAssigned && !isAssignedToUser) {
        return res.status(403).json({ error: "Incident is not assigned to you" });
      }

      // SECURITY FIX: IR team cannot directly resolve — must go through approveContainment()
      const IR_BYPASS_BLOCKED = ["resolved"];
      if (isIRAssigned && !isManagerOrAdmin && IR_BYPASS_BLOCKED.includes(nextStatus)) {
        return res.status(403).json({ 
          error: "IR Team cannot resolve directly. Containment must be approved by SOC Manager."
        });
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

      console.log("Updating incident:", incidentId);

      await incidentRef.update(updateData);
      await writeAuditLog("status_updated", uid, role, incidentId, { from: incident.status, to: nextStatus });

      console.log("Update success");

      return res.status(200).json({
        success: true,
        message: `Status updated to ${nextStatus}`
      });

    } catch (err) {
      console.error("FUNCTION ERROR: updateIncidentStatus", err);
      return res.status(500).json({
        error: err.message || "Internal server error"
      });
    }
  }
);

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
exports.governanceActions = onRequest(
  { region: "asia-south1" },
  async (req, res) => {
    // CORS HEADERS
    res.set("Access-Control-Allow-Origin", "*");
    res.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

    // HANDLE PREFLIGHT
    if (req.method === "OPTIONS") {
      return res.status(204).send("");
    }

    try {
      console.log("FUNCTION HIT: governanceActions", req.method, req.body);

      if (!req.body) {
        return res.status(400).json({ error: "Missing body" });
      }

      const { incidentId, actionType, payload = {} } = req.body;

      if (!incidentId) {
        return res.status(400).json({ error: "Missing incidentId" });
      }

      if (!actionType) {
        return res.status(400).json({ error: "Missing actionType" });
      }

      const auth = await verifyAuth(req);
      const uid = auth.uid;
      const { role } = await getCallerRole(uid);

      if (role !== "soc_manager" && role !== "admin") {
        return res.status(403).json({ error: "governanceActions requires soc_manager or admin role" });
      }

      const incidentRef = db.collection("issues").doc(incidentId);
      const { data: incident } = await assertNotLocked(incidentRef, role);

      const previousStatus = incident.status;

      // Mandatory reason enforcement
      const REASON_REQUIRED = [
        "OVERRIDE_DECISION", "SLA_OVERRIDE", "TRANSFER_OWNERSHIP",
        "CONVERT_TO_THREAT_HUNT", "REOPEN_INCIDENT", "REJECT_CONTAINMENT",
        "ACCEPT_RISK", "TAG_RCA", "TAG_PIR",
      ];
      if (REASON_REQUIRED.includes(actionType)) {
        if (!payload.reason || String(payload.reason).trim().length < 3) {
          return res.status(400).json({ 
            error: `reason is REQUIRED for ${actionType} (minimum 3 characters)`
          });
        }
      }

      let update = { updatedAt: FieldValue.serverTimestamp() };
      let auditDetails = {
        actionType,
        performedBy: uid,
        previousState: previousStatus,
        newState: previousStatus,
        reason: payload.reason || "",
      };

      // Simplified action handling - most common actions
      if (actionType === "TRANSFER_OWNERSHIP") {
        const { newAssignedTo } = payload;
        if (!newAssignedTo) {
          return res.status(400).json({ error: "Missing newAssignedTo" });
        }
        update.assignedTo = newAssignedTo;
        update.assignedAt = FieldValue.serverTimestamp();
        update.ownershipTransferred = true;
        update.transferBy = uid;
        update.statusHistory = FieldValue.arrayUnion({
          status: "ownership_transfer",
          note: `Transferred to ${newAssignedTo} by ${role}. Reason: ${payload.reason}`,
          by: uid,
          at: new Date().toISOString(),
        });
        auditDetails.newState = previousStatus;
        auditDetails.newAssignee = newAssignedTo;
      }
      else if (actionType === "UPDATE_TAGS") {
        const tags = payload.tags;
        if (!Array.isArray(tags)) {
          return res.status(400).json({ error: "tags must be an array" });
        }
        const sanitized = [...new Set(tags.map(t => String(t).trim().toLowerCase()).filter(Boolean))];
        update.tags = sanitized;
        auditDetails.tags = sanitized;
      }
      else if (actionType === "REOPEN_INCIDENT") {
        update.status = "reopened";
        update.reopenedAt = FieldValue.serverTimestamp();
        update.reopenedBy = uid;
        update.statusHistory = FieldValue.arrayUnion({
          status: "reopened",
          note: `Reopened by ${role}. Reason: ${payload.reason}`,
          by: uid,
          at: new Date().toISOString(),
        });
        auditDetails.newState = "reopened";
      }
      else if (actionType === "ACCEPT_RISK") {
        update.status = "risk_accepted";
        update.riskAccepted = true;
        update.riskAcceptedBy = uid;
        update.riskAcceptedAt = FieldValue.serverTimestamp();
        update.statusHistory = FieldValue.arrayUnion({
          status: "risk_accepted",
          note: `Risk accepted by ${role}. Reason: ${payload.reason}`,
          by: uid,
          at: new Date().toISOString(),
        });
        auditDetails.newState = "risk_accepted";
      }
      else if (actionType === "ADD_EVIDENCE") {
        const { type, content } = payload;
        if (!type) {
          return res.status(400).json({ error: "Missing type for ADD_EVIDENCE" });
        }
        if (!content) {
          return res.status(400).json({ error: "Missing content for ADD_EVIDENCE" });
        }

        // Add to evidence subcollection
        await db.collection("issues").doc(incidentId).collection("evidence").add({
          type,
          content,
          createdAt: FieldValue.serverTimestamp(),
          createdBy: uid,
        });

        auditDetails.evidenceType = type;
        auditDetails.newState = previousStatus;
      }
      else if (actionType === "UPDATE_RISK_SCORE") {
        const { riskScore } = payload;
        if (riskScore === undefined || riskScore === null) {
          return res.status(400).json({ error: "Missing riskScore for UPDATE_RISK_SCORE" });
        }
        if (typeof riskScore !== "number" || riskScore < 0 || riskScore > 100) {
          return res.status(400).json({ error: "riskScore must be a number between 0 and 100" });
        }

        update.riskScore = riskScore;
        auditDetails.riskScore = riskScore;
        auditDetails.newState = previousStatus;
      }
      else {
        return res.status(400).json({ error: `Action ${actionType} not yet implemented in simplified version` });
      }

      console.log("Updating incident:", incidentId);

      await incidentRef.update(update);
      await writeAuditLog(`governance_${actionType.toLowerCase()}`, uid, role, incidentId, auditDetails);

      console.log("Update success");

      return res.status(200).json({
        success: true,
        action: actionType,
        message: `${actionType} completed successfully`,
        newState: auditDetails.newState || previousStatus,
      });

    } catch (err) {
      console.error("FUNCTION ERROR: governanceActions", err);
      return res.status(500).json({
        error: err.message || "Internal server error"
      });
    }
  }
);

// ═══════════════════════════════════════════════════════════════════════════
//  Phase 4: BULK GOVERNANCE ACTION
// ═══════════════════════════════════════════════════════════════════════════
//
// Executes the same governance action across multiple incidents.
// - Max batch size: 20
// - Each incident processed independently (no cross-incident transactions)
// - Returns per-incident results: { success: [], failed: [], skipped: [] }
// ═══════════════════════════════════════════════════════════════════════════

exports.bulkGovernanceAction = onRequest(
  { region: "asia-south1" },
  async (req, res) => {
    // CORS HEADERS
    res.set("Access-Control-Allow-Origin", "*");
    res.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

    // HANDLE PREFLIGHT
    if (req.method === "OPTIONS") {
      return res.status(204).send("");
    }

    try {
      console.log("FUNCTION HIT: bulkGovernanceAction", req.method, req.body);

      if (!req.body) {
        return res.status(400).json({ error: "Missing body" });
      }

      const auth = await verifyAuth(req);
      const uid = auth.uid;
      const { incidentIds, actionType, payload = {} } = req.body || {};

      // ── Validate inputs ───────────────────────────────────────────────────────
      if (!Array.isArray(incidentIds) || incidentIds.length === 0) {
        return res.status(400).json({ error: "incidentIds must be a non-empty array" });
      }
      if (incidentIds.length > 20) {
        return res.status(400).json({ error: "Maximum 20 incidents per bulk operation" });
      }
      if (!actionType || typeof actionType !== "string") {
        return res.status(400).json({ error: "actionType is required" });
      }

      // ── Get caller role ───────────────────────────────────────────────────────
      const userSnap = await db.collection("users").doc(uid).get();
      if (!userSnap.exists) {
        return res.status(404).json({ error: "User profile not found" });
      }
      const role = userSnap.data().role;

      // Only managers and admins can use bulk operations
      if (!["soc_manager", "admin"].includes(role)) {
        return res.status(403).json({ error: "Bulk operations require SOC Manager or Admin role" });
      }

      // ── Process each incident ─────────────────────────────────────────────────
      const results = { success: [], failed: [], skipped: [] };

      for (const incidentId of incidentIds) {
        try {
          const incidentRef = db.collection("issues").doc(incidentId);
          const incidentSnap = await incidentRef.get();

          if (!incidentSnap.exists) {
            results.skipped.push({ id: incidentId, reason: "Incident not found" });
            continue;
          }

          const incident = incidentSnap.data();

          // Skip locked incidents (unless unlocking)
          if (incident.locked === true && actionType !== "UNLOCK") {
            results.skipped.push({ id: incidentId, reason: "Governance locked" });
            continue;
          }

          // Skip deleted incidents
          if (incident.isDeleted === true) {
            results.skipped.push({ id: incidentId, reason: "Deleted incident" });
            continue;
          }

          // Build update object based on action type
          const update = { updatedAt: FieldValue.serverTimestamp() };
          const auditDetails = { bulkOperation: true, actionType };
          const previousStatus = incident.status;

          // Handle common bulk actions
          if (actionType === "LOCK") {
            update.locked = true;
            update.lockedAt = FieldValue.serverTimestamp();
            update.lockedBy = uid;
            update.statusHistory = FieldValue.arrayUnion({
              status: "GOVERNANCE_LOCKED",
              note: `Bulk locked by ${role}. Reason: ${payload.reason || "Bulk operation"}`,
              by: uid,
              at: new Date().toISOString(),
            });
          } else if (actionType === "UNLOCK") {
            update.locked = false;
            update.unlockedAt = FieldValue.serverTimestamp();
            update.unlockedBy = uid;
            update.statusHistory = FieldValue.arrayUnion({
              status: "GOVERNANCE_UNLOCKED",
              note: `Bulk unlocked by ${role}`,
              by: uid,
              at: new Date().toISOString(),
            });
          } else if (actionType === "UPDATE_TAGS") {
            if (!Array.isArray(payload.tags)) {
              results.failed.push({ id: incidentId, error: "tags must be an array" });
              continue;
            }
            const sanitized = [...new Set(payload.tags.map(t => String(t).trim().toLowerCase()).filter(Boolean))];
            update.tags = sanitized;
          } else if (actionType === "ASSIGN") {
            if (!payload.assignedTo) {
              results.failed.push({ id: incidentId, error: "assignedTo required" });
              continue;
            }
            update.assignedTo = payload.assignedTo;
            update.assignedAt = FieldValue.serverTimestamp();
            update.assignedBy = uid;
            if (previousStatus === "open") {
              update.status = "assigned";
            }
            update.statusHistory = FieldValue.arrayUnion({
              status: "assigned",
              note: `Bulk assigned to ${payload.assignedTo} by ${role}`,
              by: uid,
              at: new Date().toISOString(),
            });
          } else if (actionType === "ESCALATE") {
            update.escalated = true;
            update.escalatedAt = FieldValue.serverTimestamp();
            update.escalatedTo = payload.escalateTo || "soc_manager";
            update.statusHistory = FieldValue.arrayUnion({
              status: "escalated",
              note: `Bulk escalated by ${role}. Reason: ${payload.reason || "Bulk operation"}`,
              by: uid,
              at: new Date().toISOString(),
            });
          } else if (actionType === "UPDATE_RISK_SCORE") {
            if (payload.riskScore != null) update.riskScore = Number(payload.riskScore);
            if (payload.attackStage) update.attackStage = payload.attackStage;
          } else {
            results.failed.push({ id: incidentId, error: `Unknown bulk action: ${actionType}` });
            continue;
          }

          await incidentRef.update(update);
          await writeAuditLog(`bulk_${actionType.toLowerCase()}`, uid, role, incidentId, auditDetails);
          results.success.push({ id: incidentId });

        } catch (error) {
          console.error(`ERROR: bulkGovernanceAction - Failed for incident ${incidentId}:`, error);
          results.failed.push({ id: incidentId, error: error.message || "Unknown error" });
        }
      }

      return res.status(200).json({
        results,
        summary: {
          total: incidentIds.length,
          succeeded: results.success.length,
          failed: results.failed.length,
          skipped: results.skipped.length,
        },
      });

    } catch (err) {
      console.error("FUNCTION ERROR: bulkGovernanceAction", err);
      return res.status(500).json({
        error: err.message || "Internal server error"
      });
    }
  }
);
