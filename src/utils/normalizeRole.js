const roleAliasMap = {
    "socl1": "soc_l1",
    "socl2": "soc_l2",
    "incidentresponse": "ir",
    "incident_response": "ir",
    "threathunter": "threat_hunter",
    "socmanager": "soc_manager",
    "analyst": "soc_l1", // Map legacy analyst to soc_l1
    "student": "student",
    "admin": "admin"
};

export const normalizeRole = (role) => {
    if (!role || typeof role !== "string") return null;

    // Clean the role: lowercase, trim, replace spaces/hyphens with underscores
    const cleaned = role
        .trim()
        .toLowerCase()
        .replace(/[\s-]+/g, "_")
        .replace(/__+/g, "_"); // Fix double underscores

    // Check if cleaned version matches an alias
    if (roleAliasMap[cleaned]) {
        return roleAliasMap[cleaned];
    }

    // Return the cleaned version if no alias match
    return cleaned;
};