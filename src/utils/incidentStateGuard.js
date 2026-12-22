// Incident State Machine Guard for SOC Platform
// Prevents illegal workflow transitions

// Step 1 — Create Incident State Map
export const INCIDENT_TRANSITIONS = {

  open: [
    "in_progress",
    "in_review",
    "false_positive",
    "assigned"
  ],

  in_progress: [
    "in_review",
    "confirmed_threat",
    "false_positive",
    "assigned"
  ],

  in_review: [
    "confirmed_threat",
    "false_positive",
    "assigned"
  ],

  confirmed_threat: [
    "assigned",
    "escalation_pending",
    "in_progress"
  ],

  assigned: [
    "in_progress",
    "in_review",
    "confirmed_threat",
    "escalation_pending",
    "false_positive"
  ],

  escalation_pending: [
    "assigned",
    "in_progress"
  ],

  false_positive: [
    "resolved",
    "reopened"
  ],

  contained: [
    "resolved",
    "in_progress"
  ],

  resolved: [
    "reopened"
  ],

  reopened: [
    "in_progress",
    "assigned"
  ]

}

// Step 2 — Create Guard Function
export function isValidTransition(currentStatus, nextStatus) {
  const allowed = INCIDENT_TRANSITIONS[currentStatus];
  
  if (!allowed) return false;
  
  return allowed.includes(nextStatus);
}

// Step 3 — Role-based Action Validation
export function canPerformAction(userRole, currentStatus, action) {
  const rolePermissions = {
    L1: {
      allowedTransitions: {
        "open": ["in_progress"],
        "in_progress": ["confirmed_threat", "false_positive"]
      },
      allowedActions: ["start_investigation", "confirm_threat", "mark_false_positive"]
    },
    L2: {
      allowedTransitions: {
        "confirmed_threat": ["escalation_pending", "in_progress"]
      },
      allowedActions: ["request_escalation", "continue_investigation"]
    },
    MANAGER: {
      allowedTransitions: {
        "escalation_pending": ["assigned", "in_progress"],
        "contained": ["resolved", "in_progress"]
      },
      allowedActions: ["approve_escalation", "deny_escalation", "approve_containment", "resolve_incident", "reopen_incident"]
    },
    IR: {
      allowedTransitions: {
        "assigned": ["containment_pending"],
        "containment_pending": ["contained"]
      },
      allowedActions: ["perform_containment", "investigate"]
    }
  };

  const permissions = rolePermissions[userRole];
  if (!permissions) return false;

  // Check if action is allowed for role
  if (!permissions.allowedActions.includes(action)) return false;

  // Check if transition is allowed for current status
  const allowedTransitions = permissions.allowedTransitions[currentStatus];
  if (allowedTransitions && !allowedTransitions.includes(action)) return false;

  return true;
}

// Step 4 — Status Lock Validation
export function isStatusLocked(currentStatus, action = null) {
  // Step 5 — Add Status Lock When Resolved
  if (currentStatus === "resolved" && action !== "reopen") {
    return true;
  }
  
  return false;
}

// Step 5 — Transition Validation Helper
export function validateTransition(currentStatus, nextStatus, userRole = null, action = null) {
  // Check if transition is valid
  if (!isValidTransition(currentStatus, nextStatus)) {
    return {
      valid: false,
      error: `Invalid transition: ${currentStatus} → ${nextStatus}`
    };
  }

  // Check if status is locked for this action
  if (isStatusLocked(currentStatus, action)) {
    return {
      valid: false,
      error: "Incident resolved. Reopen to perform actions."
    };
  }

  // Check role-based permissions if provided
  if (userRole && action) {
    if (!canPerformAction(userRole, currentStatus, action)) {
      return {
        valid: false,
        error: `Action '${action}' not allowed for role '${userRole}' in status '${currentStatus}'`
      };
    }
  }

  return {
    valid: true,
    error: null
  };
}

// Step 6 — Expected Workflow States
export const WORKFLOW_STATES = {
  L1_WORKFLOW: ["open", "in_progress", "confirmed_threat", "false_positive"],
  L2_WORKFLOW: ["confirmed_threat", "escalation_pending", "in_progress"],
  MANAGER_WORKFLOW: ["escalation_pending", "assigned", "contained", "resolved"],
  IR_WORKFLOW: ["assigned", "containment_pending", "contained", "resolved"]
};
