// Role Normalization Utility
// Maps legacy or variant role names to standardized format

export const ROLE_MAP = {
  // Legacy numeric variants
  "soc_11": "soc_l1",
  "soc_12": "soc_l2",
  "soc_13": "soc_manager",
  
  // Common variants
  "incident_response": "ir",
  "incidentresponse": "ir",
  "ir_team": "ir",
  "IR Team": "ir",
  "SOC L1": "soc_l1",
  "SOC L2": "soc_l2",
  "SOC Manager": "soc_manager",
  "SOC_MANAGER": "soc_manager",
  
  // Standardized roles (self-mapping)
  "soc_l1": "soc_l1",
  "soc_l2": "soc_l2",
  "soc_manager": "soc_manager",
  "ir": "ir"
};

/**
 * Normalize role to standard format
 * @param {string} role - Raw role from user object
 * @returns {string} - Normalized role
 */
export function normalizeRole(role) {
  if (!role) return role;
  return ROLE_MAP[role] || role;
}

/**
 * Normalize role array
 * @param {string[]} roles - Array of raw roles
 * @returns {string[]} - Array of normalized roles
 */
export function normalizeRoles(roles) {
  if (!roles || !Array.isArray(roles)) return roles;
  return roles.map(normalizeRole);
}

/**
 * Check if incident is visible to a role
 * Checks visibleTo, assignedTo, and escalatedTo fields
 * @param {object} incident - Incident object
 * @param {string} role - Role to check visibility for
 * @returns {boolean} - True if incident is visible to the role
 */
export function isVisibleToRole(incident, role) {
  const normalizedRole = normalizeRole(role);
  const normalizedAssignedTo = normalizeRole(incident.assignedTo);
  const normalizedEscalatedTo = normalizeRole(incident.escalatedTo);
  const normalizedVisibleTo = incident.visibleTo ? normalizeRoles(incident.visibleTo) : [];
  
  return (
    normalizedVisibleTo.includes(normalizedRole) ||
    normalizedAssignedTo === normalizedRole ||
    normalizedEscalatedTo === normalizedRole
  );
}

/**
 * Check if role is normalized
 * @param {string} role - Role to check
 * @returns {boolean} - True if role is in standard format
 */
export function isNormalizedRole(role) {
  return Object.values(ROLE_MAP).includes(role);
}
