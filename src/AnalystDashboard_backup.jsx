import {
  collection,
  onSnapshot,
  orderBy,
  query,
  doc,
  getDoc,
  serverTimestamp,
  Timestamp
} from "firebase/firestore";
import { useEffect, useMemo, useState } from "react";
import { auth, db } from "./firebase";

/* ---------- SLA HELPERS (reused from Analyst Console) ---------- */

const MS_IN_HOUR = 60 * 60 * 1000;
const urgencyRank = { high: 3, medium: 2, low: 1 };
const attentionOrder = { overdue: 0, delayed: 1, "on-time": 2 };

function hoursSince(ts) {
  if (!ts) return 0;
  const d = ts.toDate ? ts.toDate() : new Date(ts);
  return (Date.now() - d.getTime()) / MS_IN_HOUR;
}

function getSlaFlag(issue) {
  if (issue.status === "open") {
    const openedAt = issue.statusHistory?.[0]?.at;
    if (openedAt && hoursSince(openedAt) > 24) return "delayed";
  }
  if (issue.status === "assigned") {
    const assigned = issue.statusHistory?.find((h) => h.status === "assigned");
    if (assigned && hoursSince(assigned.at) > 48) return "overdue";
  }
  return "on-time";
}

function tsToMillis(ts) {
  if (!ts) return 0;
  if (typeof ts === "number") return ts;
  if (ts.toMillis) return ts.toMillis();
  if (ts.seconds) return ts.seconds * 1000;
  return 0;
}

function formatTimeAgo(ms) {
  if (!ms) return "—";
  const diff = Date.now() - ms;
  const sec = Math.floor(diff / 1000);
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min} min ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  const day = Math.floor(hr / 24);
  return `${day}d ago`;
}

function formatClock(ts) {
  const ms = tsToMillis(ts);
  if (!ms) return "—";
  const d = new Date(ms);
  return d.toLocaleString();
}

const SLA_HOURS = {
  open: 24,
  assigned: 48
};

function formatDuration(ms) {
  const abs = Math.abs(ms);
  const totalMin = Math.floor(abs / (60 * 1000));
  const h = Math.floor(totalMin / 60);
  const m = totalMin % 60;
  if (h === 0) return `${m}m`;
  return `${h}h ${m}m`;
}

function getSlaDisplay(issue) {
  const createdAtMs = tsToMillis(issue.createdAt);
  const now = Date.now();
  if (!createdAtMs) return { label: "SLA: —", color: "#999", breached: false };

  if (issue.status === "open") {
    const deadline = createdAtMs + SLA_HOURS.open * 60 * 60 * 1000;
    const remaining = deadline - now;
    if (remaining >= 0) {
      return {
        label: `⏱ SLA: ${formatDuration(remaining)} left`,
        color: "#1b5e20",
        breached: false
      };
    }
    return {
      label: `SLA BREACHED: ${formatDuration(remaining)} ago`,
      color: "#b71c1c",
      breached: true
    };
  }

  if (issue.status === "assigned" || issue.status === "in_progress") {
    const assignedEntry = issue.statusHistory?.find((h) => h.status === "assigned");
    const assignedAtMs = tsToMillis(assignedEntry?.at) || createdAtMs;
    const deadline = assignedAtMs + SLA_HOURS.assigned * 60 * 60 * 1000;
    const remaining = deadline - now;
    if (remaining >= 0) {
      return {
        label: `⏱ SLA: ${formatDuration(remaining)} left`,
        color: "#1b5e20",
        breached: false
      };
    }
    return {
      label: `SLA BREACHED: ${formatDuration(remaining)} ago`,
      color: "#b71c1c",
      breached: true
    };
  }

  return { label: "SLA: complete", color: "#0d47a1", breached: false };
}

/* ---------- UI HELPERS ---------- */

function pillStyle(bg, fg = "#fff") {
  return {
    background: bg,
    color: fg,
    padding: "4px 10px",
    borderRadius: 999,
    fontSize: 12,
    fontWeight: 800,
    lineHeight: "16px",
    display: "inline-flex",
    alignItems: "center",
    gap: 6
  };
}

function statusPill(status) {
  if (status === "open") return pillStyle("#fb8c00");
  if (status === "assigned") return pillStyle("#1976d2");
  if (status === "in_progress") return pillStyle("#6a1b9a");
  if (status === "resolved") return pillStyle("#2e7d32");
  return pillStyle("#455a64");
}

function urgencyPill(urg) {
  if (urg === "high") return pillStyle("#d32f2f");
  if (urg === "medium") return pillStyle("#f57c00");
  if (urg === "low") return pillStyle("#388e3c");
  return pillStyle("#455a64");
}

const STAFF_OPTIONS = [
  { value: "soc_l1", label: "SOC Analyst L1" },
  { value: "soc_l2", label: "SOC Analyst L2" },
  { value: "incident_response", label: "Incident Response Team" },
  { value: "threat_hunter", label: "Threat Hunter" },
  { value: "forensics", label: "Digital Forensics" },
  { value: "cloud_security", label: "Cloud Security Team" },
  { value: "network_security", label: "Network Security Team" }
];

function staffLabel(v) {
  const found = STAFF_OPTIONS.find((x) => x.value === v);
  return found ? found.label : v || "Unassigned";
}

/* ---------- MAIN COMPONENT ---------- */

export default function AnalystDashboard() {
  const [issues, setIssues] = useState([]);
  const [nowTick, setNowTick] = useState(Date.now());
  const [analystLevel, setAnalystLevel] = useState(null);
  const [analystTeam, setAnalystTeam] = useState(null);
  
  // 🔹 STEP 3 — CAPABILITY FLAGS
  const canEscalate = analystLevel === "L1" || analystLevel === "L2";
  const canContain = analystLevel === "IR" || analystLevel === "L2";
  const canReassign = analystLevel === "L2";
  const canThreatHunt = analystLevel === "TH";
  
  useEffect(() => {
    const t = setInterval(() => setNowTick(Date.now()), 60 * 1000);
    return () => clearInterval(t);
  }, []);

  /* ---------- REALTIME FETCH ---------- */
  useEffect(() => {
    const unsubAuth = auth.onAuthStateChanged(async (user) => {
      if (!user) return;

      // Fetch user capabilities FIRST
      const userRef = doc(db, "users", user.uid);
      const userSnap = await getDoc(userRef);
      
      if (userSnap.exists()) {
        const data = userSnap.data();
        setAnalystLevel(data.analystLevel);
        setAnalystTeam(data.team);
      }

      // Then fetch issues
      const q = query(
        collection(db, "issues"),
        orderBy("urgencyScore", "desc"),
        orderBy("createdAt", "desc")
      );

      const unsubSnap = onSnapshot(q, (snap) => {
        const data = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
        setIssues(data);
      });

      return () => unsubSnap();
    });

    return () => unsubAuth();
  }, []);

  /* ---------- ANALYTICS ---------- */

  // 1. Analyst Workload Panel
  const analystWorkload = useMemo(() => {
    void nowTick;
    const workload = {};
    const activeIssues = issues.filter(i => !i.isDeleted && i.status !== "resolved" && i.assignedTo === auth.currentUser?.uid);
    
    activeIssues.forEach(issue => {
      const analyst = issue.assignedTo || "unassigned";
      workload[analyst] = (workload[analyst] || 0) + 1;
      
      workload[analyst].total++;
      if (issue.status !== "resolved") workload[analyst].active++;
      if (getSlaDisplay(issue).breached) workload[analyst].slaBreached++;
      if (issue.escalated) workload[analyst].escalated++;
      if (issue.status === "resolved") workload[analyst].resolved++;
    });
    
    return workload;
  }, [issues, nowTick]);

  // 2. SLA Risk Monitor
  const slaRiskData = useMemo(() => {
    void nowTick;
    const active = issues.filter(i => !i.isDeleted && i.assignedTo === auth.currentUser?.uid);
    const approaching = [];
    const breached = [];
    const delayedOpen = [];
    const delayedAssigned = [];

    active.forEach(issue => {
      const slaDisplay = getSlaDisplay(issue);
      if (slaDisplay.breached) {
        breached.push(issue);
      } else {
        // Check if approaching breach (less than 4 hours left)
        const createdAtMs = tsToMillis(issue.createdAt);
        const now = Date.now();
        
        if (issue.status === "open") {
          const deadline = createdAtMs + SLA_HOURS.open * 60 * 60 * 1000;
          const remaining = deadline - now;
          if (remaining > 0 && remaining < 4 * 60 * 60 * 1000) {
            approaching.push(issue);
          }
          if (hoursSince(issue.statusHistory?.[0]?.at) > 24) {
            delayedOpen.push(issue);
          }
        }
        
        if ((issue.status === "assigned" || issue.status === "in_progress")) {
          const assignedEntry = issue.statusHistory?.find((h) => h.status === "assigned");
          const assignedAtMs = tsToMillis(assignedEntry?.at) || createdAtMs;
          const deadline = assignedAtMs + SLA_HOURS.assigned * 60 * 60 * 1000;
          const remaining = deadline - now;
          if (remaining > 0 && remaining < 4 * 60 * 60 * 1000) {
            approaching.push(issue);
          }
          if (hoursSince(assignedEntry?.at) > 48) {
            delayedAssigned.push(issue);
          }
        }
      }
    });

    return { approaching, breached, delayedOpen, delayedAssigned };
  }, [issues, nowTick]);

  // 3. Escalation Tracker
  const escalatedIncidents = useMemo(() => {
    return issues.filter(i => !i.isDeleted && i.escalated && i.assignedTo === auth.currentUser?.uid);
  }, [issues]);

  // 4. Incident Aging Monitor
  const incidentAging = useMemo(() => {
    void nowTick;
    const active = issues.filter(i => !i.isDeleted && i.status !== "resolved" && i.assignedTo === auth.currentUser?.uid);
    const agingData = {
      lessThan1h: 0,
      oneTo6h: 0,
      sixTo24h: 0,
      moreThan24h: 0
    };

    active.forEach(issue => {
      const age = hoursSince(issue.createdAt);
      if (age < 1) agingData.lessThan1h++;
      else if (age < 6) agingData.oneTo6h++;
      else if (age < 24) agingData.sixTo24h++;
      else agingData.moreThan24h++;
    });

    return agingData;
  }, [issues, nowTick]);

  // 5. Category-wise Threat Count
  const categoryThreatCount = useMemo(() => {
    const threats = {};
    issues.filter(i => !i.isDeleted && i.assignedTo === auth.currentUser?.uid).forEach(issue => {
      threats[issue.category] = (threats[issue.category] || 0) + 1;
    });
    return threats;
  }, [issues]);

  // 6. Top 3 Hotspot Locations
  const topHotspots = useMemo(() => {
    const locations = {};
    issues.filter(i => !i.isDeleted && i.assignedTo === auth.currentUser?.uid).forEach(issue => {
      locations[issue.location] = (locations[issue.location] || 0) + 1;
    });
    return Object.entries(locations)
      .sort(([,a], [,b]) => b - a)
      .slice(0, 3)
      .map(([loc, count]) => ({ location: loc, count }));
  }, [issues]);

  // 7. Urgency Distribution
  const urgencyDistribution = useMemo(() => {
    const distribution = { high: 0, medium: 0, low: 0 };
    issues.filter(i => !i.isDeleted && i.assignedTo === auth.currentUser?.uid).forEach(issue => {
      if (distribution[issue.urgency] !== undefined) {
        distribution[issue.urgency]++;
      }
    });
    return distribution;
  }, [issues]);

  // 8. Weekly Ops Summary
  const weeklySummary = useMemo(() => {
    const last7Days = issues.filter(i => !i.isDeleted && 
      tsToMillis(i.createdAt) > Date.now() - 7 * 24 * 60 * 60 * 1000 &&
      i.assignedTo === auth.currentUser?.uid
    );

    const total = last7Days.length;
    const resolved = last7Days.filter(i => i.status === "resolved").length;
    const slaBreached = last7Days.filter(i => getSlaDisplay(i).breached).length;

    return {
      total,
      resolved,
      slaBreached,
      resolutionRate: total > 0 ? Math.round((resolved / total) * 100) : 0
    };
  }, [issues]);

  // 9. Overall Stats
  const overallStats = useMemo(() => {
    void nowTick;
    const active = issues.filter(i => !i.isDeleted && i.assignedTo === auth.currentUser?.uid);
    const open = active.filter(i => i.status === "open").length;
    const assigned = active.filter(i => i.status === "assigned").length;
    const inProgress = active.filter(i => i.status === "in_progress").length;
    const resolved = active.filter(i => i.status === "resolved").length;
    const breached = active.filter(i => getSlaDisplay(i).breached).length;
    const escalated = active.filter(i => i.escalated).length;

    return { open, assigned, inProgress, resolved, breached, escalated };
  }, [issues, nowTick]);

  return (
    <div style={{ padding: 16 }}>
      {/* 🔹 STEP 7 — DISPLAY ANALYST LEVEL BADGE */}
      <div style={{ 
        background: "rgba(6, 182, 212, 0.1)", 
        padding: "12px 16px", 
        borderRadius: 8, 
        marginBottom: 16, 
        border: "1px solid rgba(6, 182, 212, 0.3)"
      }}>
        <div style={{ fontSize: 14, fontWeight: 600, color: "var(--text-main)" }}>
          🎯 Logged in as: SOC Analyst {analystLevel} | Team: {analystTeam}
        </div>
      </div>

      <h2 style={{ marginBottom: 10 }}>SOC Analyst Console</h2>

      {/* OVERVIEW STATS */}
      <div className="glass-panel" style={{ padding: 20, marginBottom: 16 }}>
        <h3>🔍 Operations Overview</h3>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: 12, marginTop: 12 }}>
          <div style={{ textAlign: "center", padding: 16, background: "rgba(6, 182, 212, 0.1)", borderRadius: 12, border: "1px solid rgba(6, 182, 212, 0.3)" }}>
            <div style={{ fontSize: 24, fontWeight: 900, color: "var(--text-main)" }}>{overallStats.open}</div>
            <div style={{ color: "var(--text-muted)" }}>Open</div>
          </div>
          <div style={{ textAlign: "center", padding: 16, background: "rgba(139, 92, 246, 0.1)", borderRadius: 12, border: "1px solid rgba(139, 92, 246, 0.3)" }}>
            <div style={{ fontSize: 24, fontWeight: 900, color: "var(--text-main)" }}>{overallStats.assigned}</div>
            <div style={{ color: "var(--text-muted)" }}>Assigned</div>
          </div>
          <div style={{ textAlign: "center", padding: 16, background: "rgba(168, 85, 247, 0.1)", borderRadius: 12, border: "1px solid rgba(168, 85, 247, 0.3)" }}>
            <div style={{ fontSize: 24, fontWeight: 900, color: "var(--text-main)" }}>{overallStats.inProgress}</div>
            <div style={{ color: "var(--text-muted)" }}>In Progress</div>
          </div>
          <div style={{ textAlign: "center", padding: 16, background: "rgba(16, 185, 129, 0.1)", borderRadius: 12, border: "1px solid rgba(16, 185, 129, 0.3)" }}>
            <div style={{ fontSize: 24, fontWeight: 900, color: "var(--success)" }}>{overallStats.resolved}</div>
            <div style={{ color: "var(--text-muted)" }}>Resolved</div>
          </div>
          <div style={{ textAlign: "center", padding: 16, background: "rgba(239, 68, 68, 0.1)", borderRadius: 12, border: "1px solid rgba(239, 68, 68, 0.3)" }}>
            <div style={{ fontSize: 24, fontWeight: 900, color: "var(--danger)" }}>{overallStats.breached}</div>
            <div style={{ color: "var(--text-muted)" }}>SLA Breached</div>
          </div>
          <div style={{ textAlign: "center", padding: 16, background: "rgba(245, 158, 11, 0.1)", borderRadius: 12, border: "1px solid rgba(245, 158, 11, 0.3)" }}>
            <div style={{ fontSize: 24, fontWeight: 900, color: "var(--warning)" }}>{overallStats.escalated}</div>
            <div style={{ color: "var(--text-muted)" }}>Escalated</div>
          </div>
        </div>
      </div>

      {/* 1. ANALYST WORKLOAD PANEL */}
      <div className="glass-panel" style={{ padding: 20, marginBottom: 16 }}>
        <h3>👥 Analyst Workload Panel</h3>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", gap: 12, marginTop: 12 }}>
          {Object.entries(analystWorkload).map(([analyst, data]) => (
            <div key={analyst} style={{ background: "rgba(0, 0, 0, 0.2)", borderRadius: 12, padding: 16, border: "1px solid var(--glass-border)" }}>
              <div style={{ fontWeight: 900, fontSize: 16, color: "var(--text-main)" }}>{staffLabel(analyst)}</div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8, marginTop: 8 }}>
                <div style={{ color: "var(--text-muted)" }}><b>Total:</b> {data.total}</div>
                <div style={{ color: "var(--text-muted)" }}><b>Active:</b> {data.active}</div>
                <div style={{ color: data.slaBreached ? "var(--danger)" : "var(--success)" }}>
                  <b>SLA Breached:</b> {data.slaBreached}
                </div>
                <div style={{ color: data.escalated ? "var(--warning)" : "var(--text-muted)" }}>
                  <b>Escalated:</b> {data.escalated}
                </div>
                <div style={{ color: "var(--success)" }}><b>Resolved:</b> {data.resolved}</div>
                <div style={{ color: "var(--text-muted)" }}><b>Resolution Rate:</b> {data.total > 0 ? Math.round((data.resolved / data.total) * 100) : 0}%</div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 2. SLA RISK MONITOR */}
      <div className="glass-panel" style={{ padding: 20, marginBottom: 16 }}>
        <h3>⏱ SLA Risk Monitor</h3>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: 12, marginTop: 12 }}>
          <div style={{ background: "rgba(245, 158, 11, 0.1)", borderRadius: 12, padding: 16, textAlign: "center", border: "1px solid rgba(245, 158, 11, 0.3)" }}>
            <div style={{ fontWeight: 900, color: "var(--text-main)" }}>⚠ Approaching Breach</div>
            <div style={{ fontSize: 24, fontWeight: 900, color: "var(--warning)" }}>{slaRiskData.approaching.length}</div>
          </div>
          <div style={{ background: "rgba(239, 68, 68, 0.1)", borderRadius: 12, padding: 16, textAlign: "center", border: "1px solid rgba(239, 68, 68, 0.3)" }}>
            <div style={{ fontWeight: 900, color: "var(--text-main)" }}>🚨 Already Breached</div>
            <div style={{ fontSize: 24, fontWeight: 900, color: "var(--danger)" }}>{slaRiskData.breached.length}</div>
          </div>
          <div style={{ background: "rgba(236, 72, 153, 0.1)", borderRadius: 12, padding: 16, textAlign: "center", border: "1px solid rgba(236, 72, 153, 0.3)" }}>
            <div style={{ fontWeight: 900, color: "var(--text-main)" }}>⏰ Open &gt;24h</div>
            <div style={{ fontSize: 24, fontWeight: 900, color: "#c2185b" }}>{slaRiskData.delayedOpen.length}</div>
          </div>
          <div style={{ background: "rgba(123, 31, 162, 0.1)", borderRadius: 12, padding: 16, textAlign: "center", border: "1px solid rgba(123, 31, 162, 0.3)" }}>
            <div style={{ fontWeight: 900, color: "var(--text-main)" }}>⏰ Assigned &gt;48h</div>
            <div style={{ fontSize: 24, fontWeight: 900, color: "#7b1fa2" }}>{slaRiskData.delayedAssigned.length}</div>
          </div>
        </div>

        {/* High-Risk Incidents List */}
        {(slaRiskData.approaching.length > 0 || slaRiskData.breached.length > 0) && (
          <div style={{ marginTop: 16 }}>
            <h4 style={{ color: "var(--text-main)" }}>High-Risk Incidents</h4>
            <div style={{ maxHeight: 200, overflowY: "auto" }}>
              {[...slaRiskData.breached, ...slaRiskData.approaching].slice(0, 10).map(issue => (
                <div key={issue.id} style={{ 
                  border: getSlaDisplay(issue).breached ? "2px solid var(--danger)" : "1px solid var(--glass-border)", 
                  borderRadius: 8, 
                  padding: 12, 
                  marginBottom: 8,
                  background: getSlaDisplay(issue).breached ? "rgba(239, 68, 68, 0.1)" : "rgba(0, 0, 0, 0.2)"
                }}>
                  <div style={{ fontWeight: 900 }}>{issue.title}</div>
                  <div style={{ display: "flex", gap: 8, marginTop: 4 }}>
                    <span style={statusPill(issue.status)}>{issue.status}</span>
                    <span style={urgencyPill(issue.urgency)}>{issue.urgency}</span>
                    <span style={pillStyle("#263238")}>{staffLabel(issue.assignedTo)}</span>
                  </div>
                  <div style={{ fontSize: 12, marginTop: 4, color: getSlaDisplay(issue).color }}>
                    {getSlaDisplay(issue).label}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* 3. ESCALATION TRACKER */}
      <div className="glass-panel" style={{ padding: 20, marginBottom: 16 }}>
        <h3>🚨 Escalation Tracker</h3>
        <div style={{ fontSize: 14, marginBottom: 12, color: "var(--text-muted)" }}>
          <b style={{ color: "var(--text-main)" }}>{escalatedIncidents.length}</b> escalated incidents requiring attention
        </div>
        
        <div style={{ maxHeight: 300, overflowY: "auto" }}>
          {escalatedIncidents.slice(0, 10).map(issue => (
            <div key={issue.id} style={{ border: "1px solid var(--glass-border)", borderRadius: 12, padding: 16, marginBottom: 12, background: "rgba(0, 0, 0, 0.2)" }}>
              <div style={{ fontWeight: 900, fontSize: 16, color: "var(--text-main)" }}>{issue.title}</div>
              <div style={{ display: "flex", gap: 8, marginTop: 8, flexWrap: "wrap" }}>
                <span style={statusPill(issue.status)}>{issue.status}</span>
                <span style={urgencyPill(issue.urgency)}>{issue.urgency}</span>
                <span style={pillStyle("#000")}>🚨 ESCALATED</span>
              </div>
              <div style={{ marginTop: 8, fontSize: 13, color: "var(--text-muted)" }}>
                📍 {issue.location} • 🧠 {issue.category}
              </div>
              <div style={{ marginTop: 4, fontSize: 12, color: "var(--text-muted)" }}>
                Assigned to: <b style={{ color: "var(--text-main)" }}>{staffLabel(issue.assignedTo)}</b> • Escalated: <b style={{ color: "var(--text-main)" }}>{formatTimeAgo(tsToMillis(issue.escalatedAt))}</b>
              </div>
              <div style={{ marginTop: 4, fontSize: 12, color: getSlaDisplay(issue).color }}>
                {getSlaDisplay(issue).label}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 4. INCIDENT AGING MONITOR */}
      <div className="glass-panel" style={{ padding: 20, marginBottom: 16 }}>
        <h3>⏳ Incident Aging Monitor</h3>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: 12, marginTop: 12 }}>
          <div style={{ textAlign: "center", padding: 16, background: "rgba(16, 185, 129, 0.1)", borderRadius: 12, border: "1px solid rgba(16, 185, 129, 0.3)" }}>
            <div style={{ fontSize: 20, fontWeight: 900, color: "var(--success)" }}>{incidentAging.lessThan1h}</div>
            <div style={{ color: "var(--text-muted)" }}>&lt; 1 hour</div>
          </div>
          <div style={{ textAlign: "center", padding: 16, background: "rgba(245, 158, 11, 0.1)", borderRadius: 12, border: "1px solid rgba(245, 158, 11, 0.3)" }}>
            <div style={{ fontSize: 20, fontWeight: 900, color: "var(--warning)" }}>{incidentAging.oneTo6h}</div>
            <div style={{ color: "var(--text-muted)" }}>1-6 hours</div>
          </div>
          <div style={{ textAlign: "center", padding: 16, background: "rgba(239, 68, 68, 0.1)", borderRadius: 12, border: "1px solid rgba(239, 68, 68, 0.3)" }}>
            <div style={{ fontSize: 20, fontWeight: 900, color: "#ef6c00" }}>{incidentAging.sixTo24h}</div>
            <div style={{ color: "var(--text-muted)" }}>6-24 hours</div>
          </div>
          <div style={{ textAlign: "center", padding: 16, background: "rgba(183, 28, 28, 0.1)", borderRadius: 12, border: "1px solid rgba(183, 28, 28, 0.3)" }}>
            <div style={{ fontSize: 20, fontWeight: 900, color: "var(--danger)" }}>{incidentAging.moreThan24h}</div>
            <div style={{ color: "var(--text-muted)" }}>&gt; 24 hours</div>
          </div>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, marginBottom: 16 }}>
        {/* 5. CATEGORY-WISE THREAT COUNT */}
        <div className="glass-panel" style={{ padding: 20 }}>
          <h3>🧠 Category-wise Threat Count</h3>
          <div style={{ marginTop: 12 }}>
            {Object.entries(categoryThreatCount).map(([category, count]) => (
              <div key={category} style={{ display: "flex", justifyContent: "space-between", padding: "8px 0", borderBottom: "1px solid var(--glass-border)" }}>
                <span style={{ textTransform: "capitalize", color: "var(--text-muted)" }}>{category.replace("_", " ")}</span>
                <span style={{ fontWeight: 900, fontSize: 16, color: "var(--text-main)" }}>{count}</span>
              </div>
            ))}
          </div>
        </div>

        {/* 6. TOP 3 HOTSPOT LOCATIONS */}
        <div className="glass-panel" style={{ padding: 20 }}>
          <h3>📍 Top 3 Hotspot Locations</h3>
          <div style={{ marginTop: 12 }}>
            {topHotspots.map(([location, count], index) => (
              <div key={location} style={{ 
                display: "flex", 
                justifyContent: "space-between", 
                alignItems: "center",
                padding: "12px",
                borderRadius: 8,
                marginBottom: 8,
                background: index === 0 ? "rgba(239, 68, 68, 0.1)" : index === 1 ? "rgba(245, 158, 11, 0.1)" : "rgba(16, 185, 129, 0.1)",
                border: index === 0 ? "1px solid rgba(239, 68, 68, 0.3)" : index === 1 ? "1px solid rgba(245, 158, 11, 0.3)" : "1px solid rgba(16, 185, 129, 0.3)"
              }}>
                <div>
                  <div style={{ fontWeight: 900, fontSize: 16, color: "var(--text-main)" }}>#{index + 1} {location}</div>
                  <div style={{ fontSize: 12, opacity: 0.7, color: "var(--text-muted)" }}>Most affected location</div>
                </div>
                <div style={{ fontSize: 20, fontWeight: 900, color: "var(--text-main)" }}>{count}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, marginBottom: 16 }}>
        {/* 7. URGENCY DISTRIBUTION */}
        <div className="glass-panel" style={{ padding: 20 }}>
          <h3>⚡ Urgency Distribution</h3>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12, marginTop: 12 }}>
            <div style={{ textAlign: "center", padding: 16, background: "rgba(239, 68, 68, 0.1)", borderRadius: 12, border: "1px solid rgba(239, 68, 68, 0.3)" }}>
              <div style={{ fontSize: 24, fontWeight: 900, color: "var(--danger)" }}>{urgencyDistribution.high}</div>
              <div style={{ color: "var(--text-muted)" }}>High</div>
            </div>
            <div style={{ textAlign: "center", padding: 16, background: "rgba(245, 158, 11, 0.1)", borderRadius: 12, border: "1px solid rgba(245, 158, 11, 0.3)" }}>
              <div style={{ fontSize: 24, fontWeight: 900, color: "var(--warning)" }}>{urgencyDistribution.medium}</div>
              <div style={{ color: "var(--text-muted)" }}>Medium</div>
            </div>
            <div style={{ textAlign: "center", padding: 16, background: "rgba(16, 185, 129, 0.1)", borderRadius: 12, border: "1px solid rgba(16, 185, 129, 0.3)" }}>
              <div style={{ fontSize: 24, fontWeight: 900, color: "var(--success)" }}>{urgencyDistribution.low}</div>
              <div style={{ color: "var(--text-muted)" }}>Low</div>
            </div>
          </div>
        </div>

        {/* 8. WEEKLY OPS SUMMARY */}
        <div className="glass-panel" style={{ padding: 20 }}>
          <h3>📊 Weekly Operations Summary</h3>
          <div style={{ marginTop: 12 }}>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
              <div style={{ textAlign: "center", padding: 16, background: "rgba(0, 0, 0, 0.2)", borderRadius: 12, border: "1px solid var(--glass-border)" }}>
                <div style={{ fontSize: 20, fontWeight: 900, color: "var(--text-main)" }}>{weeklySummary.total}</div>
                <div style={{ color: "var(--text-muted)" }}>Total Incidents</div>
              </div>
              <div style={{ textAlign: "center", padding: 16, background: "rgba(16, 185, 129, 0.1)", borderRadius: 12, border: "1px solid rgba(16, 185, 129, 0.3)" }}>
                <div style={{ fontSize: 20, fontWeight: 900, color: "var(--success)" }}>{weeklySummary.resolved}</div>
                <div style={{ color: "var(--text-muted)" }}>Resolved</div>
              </div>
              <div style={{ textAlign: "center", padding: 16, background: "rgba(239, 68, 68, 0.1)", borderRadius: 12, border: "1px solid rgba(239, 68, 68, 0.3)" }}>
                <div style={{ fontSize: 20, fontWeight: 900, color: "var(--danger)" }}>{weeklySummary.slaBreached}</div>
                <div style={{ color: "var(--text-muted)" }}>SLA Breached</div>
              </div>
              <div style={{ textAlign: "center", padding: 16, background: "rgba(6, 182, 212, 0.1)", borderRadius: 12, border: "1px solid rgba(6, 182, 212, 0.3)" }}>
                <div style={{ fontSize: 20, fontWeight: 900, color: "var(--primary)" }}>{weeklySummary.resolutionRate}%</div>
                <div style={{ color: "var(--text-muted)" }}>Resolution Rate</div>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* LIVE INCIDENTS MONITOR */}
      <div className="glass-panel" style={{ padding: 20 }}>
        <h3>🔴 Live Incidents Monitor</h3>
        <div style={{ maxHeight: 400, overflowY: "auto", marginTop: 12 }}>
          {issues.filter(i => !i.isDeleted && i.status !== "resolved" && i.assignedTo === auth.currentUser?.uid).slice(0, 20).map(issue => (
            <div key={issue.id} style={{ 
              border: getSlaDisplay(issue).breached ? "2px solid var(--danger)" : "1px solid var(--glass-border)", 
              borderRadius: 8, 
              padding: 12, 
              marginBottom: 8,
              background: getSlaDisplay(issue).breached ? "rgba(239, 68, 68, 0.1)" : "rgba(0, 0, 0, 0.2)"
            }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
                <div style={{ flex: 1 }}>
                  <div style={{ fontWeight: 900, fontSize: 14, color: "var(--text-main)" }}>{issue.title}</div>
                  <div style={{ display: "flex", gap: 8, marginTop: 6, flexWrap: "wrap" }}>
                    <span style={statusPill(issue.status)}>{issue.status}</span>
                    <span style={urgencyPill(issue.urgency)}>{issue.urgency}</span>
                    {issue.escalated && <span style={pillStyle("#000")}>🚨 ESCALATED</span>}
                  </div>
                  <div style={{ fontSize: 12, marginTop: 6, color: "var(--text-muted)" }}>
                    📍 {issue.location} • 🧠 {issue.category} • 👷 {staffLabel(issue.assignedTo)}
                  </div>
                  <div style={{ marginTop: 4, fontSize: 12, color: getSlaDisplay(issue).color }}>
                    {getSlaDisplay(issue).label}
                  </div>
                </div>
                <div style={{ textAlign: "right", marginLeft: 12 }}>
                  <div style={{ fontSize: 12, fontWeight: 900, color: getSlaDisplay(issue).color }}>
                    {getSlaDisplay(issue).label}
                  </div>
                  <div style={{ fontSize: 11, opacity: 0.7, marginTop: 4, color: "var(--text-muted)" }}>
                    {formatTimeAgo(tsToMillis(issue.createdAt))}
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}