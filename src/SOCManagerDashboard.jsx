import React, { useEffect, useState, useMemo } from "react";
import {
  collection,
  onSnapshot,
  orderBy,
  query,
  doc,
  getDoc,
  updateDoc,
  serverTimestamp,
  Timestamp,
  arrayUnion
} from "firebase/firestore";
import { useNavigate } from "react-router-dom";
import { auth, db } from "./firebase";
import { onAuthStateChanged } from "firebase/auth";
import { validateTransition } from "./utils/incidentStateGuard";

export default function SOCManagerDashboard() {
  console.log("SOC MANAGER DASHBOARD MOUNTED");
  const navigate = useNavigate();

  // 🔧 STEP 1 — AUTH INITIALIZATION FIX
  const [firebaseUser, setFirebaseUser] = useState(null);
  const [authReady, setAuthReady] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [issues, setIssues] = useState([]);
  const [usersData, setUsersData] = useState({});

  // ✅ NEW FUNCTION - Override Triage Status
  const overrideTriageStatus = async (issueId, newStatus) => {
    try {
      await updateDoc(doc(db, "issues", issueId), {
        triageStatus: newStatus,
        managerOverride: true,
        overrideBy: auth.currentUser?.uid,
        overrideAt: serverTimestamp()
      });
    } catch (err) {
      console.error("Override failed:", err);
    }
  };

  // ✅ NEW FUNCTIONS - Containment Decision
  const approveContainment = async (issueId) => {
    // Check if incident is governance locked
    const issueRef = doc(db, "issues", issueId);
    const issueSnap = await getDoc(issueRef);
    const issue = issueSnap.data();
    
    // Step 3 — Integrate Guard Into Status Updates
    const validation = validateTransition(issue.status, "resolved");
    if (!validation.valid) {
      alert(validation.error);
      return;
    }
    
    if (issue.locked) {
      alert("Governance Locked. SOC Manager intervention required.");
      return;
    }
    
    try {
      await updateDoc(doc(db, "issues", issueId), {
        managerReviewStatus: "approved",
        readyForManagerReview: false,
        status: "resolved",
        managerReviewBy: auth.currentUser?.uid,
        managerReviewAt: serverTimestamp()
      });
      alert("✅ Containment approved and incident resolved");
    } catch (err) {
      console.error("Containment approval failed:", err);
      alert("Failed to approve containment");
    }
  };

  const rejectContainment = async (issueId) => {
    // Check if incident is governance locked
    const issueRef = doc(db, "issues", issueId);
    const issueSnap = await getDoc(issueRef);
    const issue = issueSnap.data();
    
    if (issue.locked) {
      alert("Governance Locked. SOC Manager intervention required.");
      return;
    }
    
    try {
      await updateDoc(doc(db, "issues", issueId), {
        managerReviewStatus: "rejected",
        readyForManagerReview: false,
        status: "in_progress"
      });
      alert("❌ Containment rejected and incident returned to in progress");
    } catch (err) {
      console.error("Containment rejection failed:", err);
      alert("Failed to reject containment");
    }
  };

  // ✅ NEW FUNCTIONS - Escalation Approval (STEP 3 & 4)
  const approveEscalation = async (issueId) => {
    // Get current issue data for validation
    const issueRef = doc(db, "issues", issueId);
    const issueSnap = await getDoc(issueRef);
    const issue = issueSnap.data();
    
    // Step 3 — Integrate Guard Into Status Updates
    const validation = validateTransition(issue.status, "assigned");
    if (!validation.valid) {
      alert(validation.error);
      return;
    }
    
    try {
      await updateDoc(doc(db, "issues", issueId), {
        // STEP 4 — Approve Escalation Logic (Fixed)
        escalationApproved: true,
        escalationApprovedBy: auth.currentUser?.uid,
        escalationApprovedAt: serverTimestamp(),
        
        // Assign to IR Team
        assignedTo: "IR Team",
        assignedBy: auth.currentUser?.email,
        
        // Set governanceLock to false and status to in_progress
        governanceLock: false,
        status: "in_progress",
        
        statusHistory: arrayUnion({
          status: "ESCALATION_APPROVED",
          note: `Escalation approved by SOC Manager ${auth.currentUser?.email}`,
          at: Timestamp.now()
        })
      });
      alert("✅ Escalation approved and assigned to IR Team");
    } catch (err) {
      console.error("Escalation approval failed:", err);
      alert("Failed to approve escalation");
    }
  };

  // Step 6 — Add Reopen Incident Function
  const reopenIncident = async (issueId) => {
    // Get current issue data for validation
    const issueRef = doc(db, "issues", issueId);
    const issueSnap = await getDoc(issueRef);
    const issue = issueSnap.data();
    
    // Step 3 — Integrate Guard Into Status Updates
    const validation = validateTransition(issue.status, "reopened");
    if (!validation.valid) {
      alert(validation.error);
      return;
    }
    
    try {
      await updateDoc(doc(db, "issues", issueId), {
        status: "reopened",
        statusHistory: arrayUnion({
          status: "REOPENED",
          note: `Incident reopened by SOC Manager ${auth.currentUser?.email}`,
          at: Timestamp.now()
        }),
        updatedAt: serverTimestamp()
      });
      alert("✅ Incident reopened successfully");
    } catch (err) {
      console.error("Incident reopen failed:", err);
      alert("Failed to reopen incident");
    }
  };

  const denyEscalation = async (issueId) => {
    try {
      await updateDoc(doc(db, "issues", issueId), {
        // STEP 4 — Deny Escalation
        escalationDenied: true,
        escalationRequested: false,
        escalationDeniedBy: auth.currentUser?.uid,
        escalationDeniedAt: serverTimestamp(),
        
        statusHistory: arrayUnion({
          status: "ESCALATION_DENIED",
          note: `Escalation denied by SOC Manager ${auth.currentUser?.email}`,
          at: Timestamp.now()
        })
      });
      alert("❌ Escalation denied");
    } catch (err) {
      console.error("Escalation denial failed:", err);
      alert("Failed to deny escalation");
    }
  };

  const assignToSOC = async (issueId, team) => {
    try {
      await updateDoc(doc(db, "issues", issueId), {
        // Assign SOC L2 Logic
        assignedTo: team,
        escalationRequested: false,
        status: "assigned",
        updatedAt: serverTimestamp(),
        statusHistory: arrayUnion({
          status: "ASSIGNED_TO_SOC",
          note: `Assigned to ${team} by SOC Manager ${auth.currentUser?.email}`,
          at: Timestamp.now()
        })
      });
      alert(`✅ Incident assigned to ${team}`);
    } catch (err) {
      console.error("Assignment failed:", err);
      alert("Failed to assign incident");
    }
  };

  // ✅ NEW FUNCTION - Force SLA Priority
  const forceSLA = async (issueId) => {
    // Check if incident is governance locked
    const issueRef = doc(db, "issues", issueId);
    const issueSnap = await getDoc(issueRef);
    const issue = issueSnap.data();
    
    if (issue.locked) {
      alert("Governance Locked. SOC Manager intervention required.");
      return;
    }
    
    try {
      await updateDoc(doc(db, "issues", issueId), {
        urgency: "critical",
        managerPriorityOverride: true,
        priorityForcedAt: serverTimestamp()
      });
    } catch (err) {
      console.error("Force SLA failed:", err);
    }
  };

  // ✅ NEW FUNCTION - Transfer Ownership
  const transferOwnership = async (issueId, newTeam) => {
    // Check if incident is governance locked
    const issueRef = doc(db, "issues", issueId);
    const issueSnap = await getDoc(issueRef);
    const issue = issueSnap.data();
    
    if (issue.locked) {
      alert("Governance Locked. SOC Manager intervention required.");
      return;
    }
    
    try {
      await updateDoc(doc(db, "issues", issueId), {
        assignedTo: newTeam,
        ownershipTransferred: true,
        transferBy: auth.currentUser?.uid,
        transferAt: serverTimestamp()
      });
    } catch (err) {
      console.error("Transfer ownership failed:", err);
    }
  };

  // ✅ NEW FUNCTION - Delete False Positive
  const deleteFalsePositive = async (issueId) => {
    // Check if incident is governance locked
    const issueRef = doc(db, "issues", issueId);
    const issueSnap = await getDoc(issueRef);
    const issue = issueSnap.data();
    
    if (issue.locked) {
      alert("Governance Locked. SOC Manager intervention required.");
      return;
    }
    
    const confirmed = window.confirm("Are you sure?");
    if (!confirmed) return;
    
    try {
      await updateDoc(doc(db, "issues", issueId), {
        isDeleted: true,
        deletedAt: serverTimestamp(),
        deletedBy: auth.currentUser?.uid,
        statusHistory: arrayUnion({
          status: "false_positive",
          at: Timestamp.now(),
          note: `Marked as false positive by ${auth.currentUser?.email}`
        })
      });
    } catch (err) {
      console.error("Delete false positive failed:", err);
    }
  };

  // 🟩 WINDSURF PROMPT — STEP 7
  const lockIncident = async (issueId) => {
    try {
      await updateDoc(doc(db, "issues", issueId), {
        locked: true,
        lockedBy: auth.currentUser?.uid,
        lockedAt: serverTimestamp()
      });
    } catch (err) {
      console.error("Lock failed:", err);
    }
  };

  // 🟩 WINDSURF PROMPT — STEP 8
  const markBusinessRisk = async (issueId, risk) => {
    try {
      await updateDoc(doc(db, "issues", issueId), {
        businessRisk: risk,
        riskMarkedBy: auth.currentUser?.uid,
        riskMarkedAt: serverTimestamp()
      });
    } catch (err) {
      console.error("Risk marking failed:", err);
    }
  };

  // 🎯 NEW FUNCTION - Convert to Threat Hunt
  const convertToThreatHunt = async (issueId) => {
    try {
      await updateDoc(doc(db, "issues", issueId), {
        huntCase: true,
        assignedTo: "Threat Hunter",
        assignedBy: "soc_manager",
        status: "assigned",
        updatedAt: Timestamp.now(),
        statusHistory: arrayUnion({
          status: "MANAGER_ACTION",
          note: "Converted to Threat Hunt by SOC Manager",
          at: Timestamp.now()
        })
      });
    } catch (err) {
      console.error("Threat hunt conversion failed:", err);
    }
  };

  // 🔥 NEW FUNCTION - Escalate to IR (Fixed)
  const escalateToIR = async (issueId) => {
    // Check if incident is governance locked
    const issueRef = doc(db, "issues", issueId);
    const issueSnap = await getDoc(issueRef);
    const issue = issueSnap.data();
    
    if (issue.locked) {
      alert("Governance Locked. SOC Manager intervention required.");
      return;
    }
    
    try {
      await updateDoc(doc(db, "issues", issueId), {
        // Create escalation request instead of direct assignment
        escalationRequested: true,
        escalationRequestedBy: auth.currentUser?.email,
        escalationRequestedAt: serverTimestamp(),
        escalationApproved: false,
        
        // Keep existing escalation fields for compatibility
        escalated: true,
        escalatedTo: "IR Team",
        status: "escalation_pending",
        updatedAt: serverTimestamp(),
        statusHistory: arrayUnion({
          status: "ESCALATION_REQUESTED",
          note: `Escalation to IR requested by SOC Manager ${auth.currentUser?.email}`,
          at: Timestamp.now()
        })
      });
      alert("🚨 Escalation request submitted to SOC Manager for approval");
    } catch (err) {
      console.error("Escalation failed:", err);
    }
  };

  // 📝 NEW FUNCTION - Post Incident Review
  const postIncidentReview = async (issueId) => {
    try {
      await updateDoc(doc(db, "issues", issueId), {
        pirRequired: true
      });
    } catch (err) {
      console.error("PIR marking failed:", err);
    }
  };

  // ✅ NEW FUNCTION - Accept Risk
  const acceptRisk = async (issueId) => {
    try {
      await updateDoc(doc(db, "issues", issueId), {
        riskAccepted: true,
        riskAcceptedBy: auth.currentUser?.uid,
        riskAcceptedAt: serverTimestamp()
      });
    } catch (err) {
      console.error("Risk acceptance failed:", err);
    }
  };

  // ✅ REAL ENTERPRISE FIX (Used in RBAC Systems)
  useEffect(() => {
    let unsub = null;

    const checkAuth = () => {
      if (auth.currentUser) {
        handleUser(auth.currentUser);
      } else {
        unsub = onAuthStateChanged(auth, (user) => {
          handleUser(user);
        });
      }
    };

    const handleUser = async (user) => {
      if (!user) {
        setAuthReady(true);
        return;
      }

      try {
        const userDoc = await getDoc(doc(db, "users", user.uid));

        if (userDoc.exists()) {
          const role = userDoc.data().role;
          console.log("Fetched role:", role);

          if (role === "soc_manager") {
            setAuthorized(true);
          }
        }
      } catch (err) {
        console.error("Role fetch failed:", err);
      }

      setAuthReady(true);
    };

    checkAuth();

    return () => unsub && unsub();
  }, []);

  // � STEP 2 — INCIDENT FETCH SAFETY
  useEffect(() => {
    if (!authorized) return;

    const q = query(
      collection(db, "issues"),
      orderBy("createdAt", "desc")
    );

    const unsubscribe = onSnapshot(q, (snapshot) => {
      const data = snapshot.docs.map(doc => ({
        id: doc.id,
        ...doc.data()
      }));
      setIssues(
        data.filter(issue => issue.isDeleted !== true)
      );
    });

    return () => unsubscribe();
  }, [authorized]);

  // 📊 Analytics Calculations
  const overallStats = useMemo(() => {
    if (!issues.length) return {
      open: 0,
      assigned: 0,
      inProgress: 0,
      resolved: 0,
      breached: 0,
      escalated: 0,
      containmentPending: 0
    };

    const stats = {
      open: issues.filter(i => i.status === "open" && !i.isDeleted).length,
      assigned: issues.filter(i => i.status === "assigned" && !i.isDeleted).length,
      inProgress: issues.filter(i => i.status === "in_progress" && !i.isDeleted).length,
      resolved: issues.filter(i => i.status === "resolved" && !i.isDeleted).length,
      breached: issues.filter(i => {
        if (!i.createdAt || i.isDeleted) return false;
        const now = new Date();
        const createdAt = i.createdAt.toDate ? i.createdAt.toDate() : new Date(i.createdAt.seconds * 1000);
        const hoursDiff = (now - createdAt) / (1000 * 60 * 60);
        return hoursDiff > 24 && i.status !== "resolved";
      }).length,
      escalated: issues.filter(i => i.escalated && !i.isDeleted).length,
      containmentPending: issues.filter(i => i.containmentRequested && !i.containmentActionTaken && !i.isDeleted).length
    };

    return stats;
  }, [issues]);

  // 👥 Analyst Workload Data
  const analystWorkload = useMemo(() => {
    const analysts = ["SOC L1", "SOC L2", "IR Team", "Threat Hunter"];
    return analysts.map(analyst => {
      const analystIssues = issues.filter(i => 
        i.assignedTo === analyst && !i.isDeleted
      );
      return {
        name: analyst,
        total: analystIssues.length,
        active: analystIssues.filter(i => i.status !== "resolved").length,
        resolved: analystIssues.filter(i => i.status === "resolved").length,
        breaches: analystIssues.filter(i => {
          if (!i.createdAt) return false;
          const now = new Date();
          const createdAt = i.createdAt.toDate ? i.createdAt.toDate() : new Date(i.createdAt.seconds * 1000);
          const hoursDiff = (now - createdAt) / (1000 * 60 * 60);
          return hoursDiff > 24 && i.status !== "resolved";
        }).length
      };
    });
  }, [issues]);

  // 🛡️ STEP 6 — Containment Queue (Fixed)
  const containmentQueue = useMemo(() => {
    return issues.filter(i => 
      i.readyForManagerReview === true && !i.isDeleted
    );
  }, [issues]);

  // 🚨 STEP 2 — Manager Escalation Queue (Fixed)
  const escalationQueue = useMemo(() => {
    return issues.filter(i => 
      // STEP 3 — Only show escalation requests
      i.escalationRequested === true && 
      i.escalationApproved === false && 
      !i.escalationDenied &&
      !i.isDeleted
    );
  }, [issues]);

  // 🎯 SLA Risk Monitor
  const slaRiskIncidents = useMemo(() => {
    return issues.filter(i => {
      if (!i.createdAt || i.isDeleted || i.status === "resolved") return false;
      const now = new Date();
      const createdAt = i.createdAt.toDate ? i.createdAt.toDate() : new Date(i.createdAt.seconds * 1000);
      const hoursDiff = (now - createdAt) / (1000 * 60 * 60);
      return hoursDiff > 22; // Less than 2 hours remaining for 24h SLA
    });
  }, [issues]);

  // 🔧 STEP 1 — ADD THIS SAFE RENDER BLOCK
  if (!authReady) {
    return <div style={{ color: "white" }}>Loading Manager Dashboard...</div>;
  }

  if (!authorized) {
    return <div style={{ color: "white" }}>Unauthorized Role</div>;
  }

  const handleDeleteIncident = async (id) => {
    try {
      const ref = doc(db, "issues", id);
      await updateDoc(ref, {
        isDeleted: true,
        deletedBy: auth.currentUser.uid,
        deletedAt: serverTimestamp(),
        statusHistory: arrayUnion({
          status: "manager_action",
          note: "Marked False Positive",
          at: Timestamp.now()
        })
      });
      alert("Incident deleted successfully");
    } catch (err) {
      console.error("Delete failed:", err);
      alert("Delete failed");
    }
  };

  const handleLockIncident = async (id) => {
    const ref = doc(db, "issues", id);
    await updateDoc(ref, {
      locked: true,
      lockedAt: Timestamp.now(),
      updatedAt: Timestamp.now(),
      statusHistory: arrayUnion({
        status: "MANAGER_ACTION",
        note: "Locked by SOC Manager",
        at: Timestamp.now()
      })
    });
  };

  const handleEscalateIR = async (id) => {
    const ref = doc(db, "issues", id);
    await updateDoc(ref, {
      escalationRequested: true,
      escalationRequestedBy: auth.currentUser?.email,
      escalationRequestedAt: serverTimestamp(),
      escalationApproved: false,
      
      escalated: true,
      escalatedTo: "IR Team",
      status: "escalation_pending",
      updatedAt: serverTimestamp(),
      statusHistory: arrayUnion({
        status: "ESCALATION_REQUESTED",
        note: `Escalation to IR requested by SOC Manager ${auth.currentUser?.email}`,
        at: Timestamp.now()
      })
    });
    alert("🚨 Escalation request submitted to SOC Manager for approval");
  };

  const handleThreatHunt = async (id) => {
    const ref = doc(db, "issues", id);
    await updateDoc(ref, {
      convertedToThreatHunt: true,
      threatHuntAt: Timestamp.now(),
      statusHistory: arrayUnion({
        status: "manager_action",
        note: "Converted to Threat Hunt",
        at: Timestamp.now()
      })
    });
  };

  const handlePIR = async (id) => {
    const ref = doc(db, "issues", id);
    await updateDoc(ref, {
      PIRRequired: true,
      PIRTaggedAt: Timestamp.now(),
      statusHistory: arrayUnion({
        status: "manager_action",
        note: "PIR Tagged",
        at: Timestamp.now()
      })
    });
  };

  const handleRCA = async (id) => {
    const ref = doc(db, "issues", id);
    await updateDoc(ref, {
      RCARequired: true,
      RCATaggedAt: Timestamp.now(),
      statusHistory: arrayUnion({
        status: "manager_action",
        note: "RCA Tagged",
        at: Timestamp.now()
      })
    });
  };

  const handleRiskAccept = async (id) => {
    const ref = doc(db, "issues", id);
    await updateDoc(ref, {
      riskAccepted: true,
      riskAcceptedAt: Timestamp.now(),
      statusHistory: arrayUnion({
        status: "manager_action",
        note: "Risk Accepted",
        at: Timestamp.now()
      })
    });
  };

  const handleUnlockIncident = async (id) => {
    const confirmUnlock = window.confirm(
      "Are you sure you want to unlock this incident?\n\nAnalysts will regain control."
    );

    if (!confirmUnlock) return;

    const ref = doc(db, "issues", id);
    await updateDoc(ref, {
      locked: false,
      unlockedAt: Timestamp.now(),
      updatedAt: Timestamp.now(),
      statusHistory: arrayUnion({
        status: "MANAGER_ACTION",
        note: "Unlocked by SOC Manager",
        at: Timestamp.now()
      })
    });
  };

  // 🎨 Glass Panel Style
  const glassPanel = {
    background: "rgba(255, 255, 255, 0.05)",
    backdropFilter: "blur(10px)",
    border: "1px solid rgba(255, 255, 255, 0.1)",
    borderRadius: "12px",
    padding: "20px",
    marginBottom: "20px"
  };

  const statCard = {
    textAlign: "center",
    padding: "16px",
    background: "rgba(255, 255, 255, 0.05)",
    borderRadius: "12px",
    border: "1px solid rgba(255, 255, 255, 0.1)"
  };

  return (
    <div style={{ padding: "20px", fontFamily: "Arial, sans-serif" }}>
      {/* Header */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "30px" }}>
        <h1 style={{ 
          fontSize: "28px", 
          fontWeight: "bold", 
          color: "white",
          margin: 0
        }}>
          SOC Manager Dashboard
        </h1>
        <button 
          onClick={() => navigate("/command-console")}
          style={{
            background: "#007bff",
            color: "white",
            border: "none",
            padding: "10px 20px",
            borderRadius: "5px",
            cursor: "pointer",
            fontSize: "14px",
            fontWeight: "bold"
          }}
        >
          Command Console
        </button>
      </div>

      {/* 1. Operations Overview */}
      <div style={glassPanel}>
        <h2 style={{ color: "#fff", marginBottom: "20px" }}>📊 Operations Overview</h2>
        <div style={{ 
          display: "grid", 
          gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", 
          gap: "12px" 
        }}>
          <div style={statCard}>
            <div style={{ fontSize: "24px", fontWeight: "bold", color: "#fff" }}>
              {overallStats.open}
            </div>
            <div style={{ color: "#aaa" }}>Open</div>
          </div>
          <div style={statCard}>
            <div style={{ fontSize: "24px", fontWeight: "bold", color: "#fff" }}>
              {overallStats.assigned}
            </div>
            <div style={{ color: "#aaa" }}>Assigned</div>
          </div>
          <div style={statCard}>
            <div style={{ fontSize: "24px", fontWeight: "bold", color: "#fff" }}>
              {overallStats.inProgress}
            </div>
            <div style={{ color: "#aaa" }}>In Progress</div>
          </div>
          <div style={statCard}>
            <div style={{ fontSize: "24px", fontWeight: "bold", color: "#4ade80" }}>
              {overallStats.resolved}
            </div>
            <div style={{ color: "#aaa" }}>Resolved</div>
          </div>
          <div style={statCard}>
            <div style={{ fontSize: "24px", fontWeight: "bold", color: "#ef4444" }}>
              {overallStats.breached}
            </div>
            <div style={{ color: "#aaa" }}>SLA Breached</div>
          </div>
          <div style={statCard}>
            <div style={{ fontSize: "24px", fontWeight: "bold", color: "#f59e0b" }}>
              {overallStats.escalated}
            </div>
            <div style={{ color: "#aaa" }}>Escalated</div>
          </div>
          <div style={statCard}>
            <div style={{ fontSize: "24px", fontWeight: "bold", color: "#8b5cf6" }}>
              {overallStats.containmentPending}
            </div>
            <div style={{ color: "#aaa" }}>Containment Pending</div>
          </div>
        </div>
      </div>

      {/* 2. Analyst Workload Panel */}
      <div style={glassPanel}>
        <h2 style={{ color: "#fff", marginBottom: "20px" }}>👥 Analyst Workload Panel</h2>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(250px, 1fr))", gap: "16px" }}>
          {analystWorkload.map((analyst, idx) => (
            <div key={idx} style={statCard}>
              <h3 style={{ color: "#fff", marginBottom: "12px" }}>{analyst.name}</h3>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px", fontSize: "14px" }}>
                <div><strong>Total:</strong> {analyst.total}</div>
                <div><strong>Active:</strong> {analyst.active}</div>
                <div><strong>Resolved:</strong> {analyst.resolved}</div>
                <div><strong>Breaches:</strong> {analyst.breaches}</div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 3. Incident Command Console */}
      <div style={glassPanel}>
        <h2 style={{ color: "#fff", marginBottom: "20px" }}>🎯 Incident Command Console</h2>
        <div style={{ display: "grid", gap: "12px" }}>
          {issues.map((incident) => (
            <div key={incident.id} style={{
              background: "rgba(255,255,255,0.05)",
              padding: "16px",
              borderRadius: "8px",
              border: "1px solid rgba(255,255,255,0.1)"
            }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px", marginBottom: "12px" }}>
                <div>
                  <div style={{ color: "#fff", fontWeight: "bold", fontSize: "14px", marginBottom: "4px" }}>
                    {incident.title}
                    {incident.locked && (
                      <span style={{
                        background: "#ef4444",
                        padding: "4px 10px",
                        borderRadius: "8px",
                        fontSize: "12px",
                        marginLeft: "8px"
                      }}>
                        🔒 Manager Locked
                      </span>
                    )}
                  </div>
                  <div style={{ color: "#aaa", fontSize: "12px" }}>
                    Assigned: {incident.assignedTo || "Unassigned"}
                  </div>
                </div>
                <div>
                  <div style={{ color: "#fff", fontSize: "12px", marginBottom: "4px" }}>
                    Status: <span style={{ 
                      background: incident.status === "resolved" ? "#4ade80" : 
                                 incident.status === "in_progress" ? "#3b82f6" :
                                 incident.status === "assigned" ? "#f59e0b" : "#ef4444",
                      padding: "2px 6px",
                      borderRadius: "4px",
                      fontSize: "10px"
                    }}>{incident.status}</span>
                  </div>
                  <div style={{ color: "#aaa", fontSize: "12px" }}>
                    Urgency: {incident.urgency || "medium"}
                  </div>
                </div>
              </div>
              <div style={{ color: "#aaa", fontSize: "11px", marginBottom: "12px" }}>
                Created: {incident.createdAt?.toDate?.()?.toLocaleString() || "Unknown"}
              </div>
              <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
                <select 
                  data-incident-id={incident.id}
                  style={{ 
                    flex: 1,
                    padding: "6px", 
                    borderRadius: "4px", 
                    background: "rgba(255,255,255,0.1)", 
                    color: "#fff", 
                    border: "1px solid rgba(255,255,255,0.2)" 
                  }}
                >
                  <option value="">Assign To...</option>
                  <option value="SOC L1">SOC L1</option>
                  <option value="SOC L2">SOC L2</option>
                  <option value="IR Team">IR Team</option>
                  <option value="Threat Hunter">Threat Hunter</option>
                </select>
                <button 
                  onClick={() => {
                    const select = document.querySelector(`select[data-incident-id="${incident.id}"]`);
                    if (select && select.value) {
                      transferOwnership(incident.id, select.value);
                    }
                  }}
                  style={{ 
                    padding: "6px 12px", 
                    borderRadius: "4px", 
                    background: "var(--secondary)", 
                    color: "#fff", 
                    border: "1px solid var(--secondary)",
                    cursor: "pointer"
                  }}
                >
                  Transfer Incident
                </button>
              </div>
              <div style={{ display: "flex", gap: "8px", alignItems: "center", marginTop: "8px" }}>
                <select 
                  data-override-id={incident.id}
                  style={{ 
                    flex: 1,
                    padding: "6px", 
                    borderRadius: "4px", 
                    background: "rgba(255,255,255,0.1)", 
                    color: "#fff", 
                    border: "1px solid rgba(255,255,255,0.2)" 
                  }}
                >
                  <option value="">Override Triage...</option>
                  <option value="false_positive">False Positive</option>
                  <option value="suspicious">Suspicious</option>
                  <option value="confirmed_threat">Confirmed Threat</option>
                </select>
                <button 
                  disabled={!authorized}
                  title={!authorized ? "Incident locked by SOC Manager" : ""}
                  style={{ 
                    padding: "6px 12px", 
                    borderRadius: "4px", 
                    background: "var(--primary)", 
                    color: "#fff", 
                    opacity: !authorized ? 0.4 : 1,
                    cursor: !authorized ? "not-allowed" : "pointer",
                    border: "1px solid var(--primary)"
                  }}
                  onClick={() => {
                    const select = document.querySelector(`select[data-override-id="${incident.id}"]`);
                    if (select && select.value) {
                      overrideTriageStatus(incident.id, select.value);
                    }
                  }}
                >
                  Override Analyst Decision
                </button>
                <button 
                  disabled={!authorized}
                  title={!authorized ? "Incident locked by SOC Manager" : ""}
                  style={{ 
                    padding: "6px 12px", 
                    borderRadius: "4px", 
                    background: "#ef4444", 
                    color: "#fff", 
                    opacity: !authorized ? 0.4 : 1,
                    cursor: !authorized ? "not-allowed" : "pointer",
                    border: "1px solid #ef4444"
                  }}
                  onClick={() => forceSLA(incident.id)}
                >
                  Force SLA Priority
                </button>
              </div>
              <div style={{ display: "flex", gap: "8px", alignItems: "center", marginTop: "8px" }}>
                <button 
                  disabled={!authorized}
                  title={!authorized ? "Incident locked by SOC Manager" : ""}
                  style={{ 
                    padding: "6px 12px", 
                    borderRadius: "4px", 
                    background: "#dc2626", 
                    color: "#fff", 
                    opacity: !authorized ? 0.4 : 1,
                    cursor: !authorized ? "not-allowed" : "pointer"
                  }}
                  onClick={() => {
                    if (window.confirm("Delete this incident?")) {
                      handleDeleteIncident(incident.id)
                    }
                  }}
                >
                  Delete False Positive
                </button>
                {incident.locked ? (
                  <button
                    onClick={() => handleUnlockIncident(incident.id)}
                    style={{background:"#10b981",color:"white"}}
                  >
                    Unlock Incident
                  </button>
                ) : (
                  <button
                    onClick={() => handleLockIncident(incident.id)}
                    style={{background:"#6b7280",color:"white"}}
                  >
                    Lock Incident
                  </button>
                )}
                <button
                  onClick={() => handleEscalateIR(incident.id)}
                  style={{background:"#9333ea",color:"white"}}
                >
                  Escalate to IR
                </button>
                <button
                  onClick={() => handleThreatHunt(incident.id)}
                  style={{background:"#0ea5e9",color:"white"}}
                >
                  Convert to Threat Hunt
                </button>
                <button
                  onClick={() => handlePIR(incident.id)}
                  style={{background:"#22c55e",color:"white"}}
                >
                  Tag PIR
                </button>
                <button
                  onClick={() => handleRCA(incident.id)}
                  style={{background:"#f59e0b",color:"white"}}
                >
                  Tag RCA
                </button>
                <button
                  onClick={() => handleRiskAccept(incident.id)}
                  style={{background:"#10b981",color:"white"}}
                >
                  Accept Risk
                </button>
              </div>
              <div style={{ display: "flex", gap: "8px", alignItems: "center", marginTop: "8px" }}>
                <select 
                  data-risk-id={incident.id}
                  style={{ 
                    flex: 1,
                    padding: "6px", 
                    borderRadius: "4px", 
                    background: "rgba(255,255,255,0.1)", 
                    color: "#fff", 
                    border: "1px solid rgba(255,255,255,0.2)" 
                  }}
                >
                  <option value="">Mark Business Risk...</option>
                  <option value="Low">Low</option>
                  <option value="Medium">Medium</option>
                  <option value="High">High</option>
                  <option value="Critical">Critical</option>
                </select>
                <button 
                  onClick={() => {
                    const select = document.querySelector(`select[data-risk-id="${incident.id}"]`);
                    if (select && select.value) {
                      markBusinessRisk(incident.id, select.value);
                    }
                  }}
                  style={{ 
                    padding: "6px 12px", 
                    borderRadius: "4px", 
                    background: "#f59e0b", 
                    color: "#fff", 
                    border: "1px solid #f59e0b",
                    cursor: "pointer"
                  }}
                >
                  Mark Business Risk
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 4. Containment Approval Queue */}
      <div style={glassPanel}>
        <h2 style={{ color: "#fff", marginBottom: "20px" }}>🛡️ Containment Approval Queue</h2>
        {containmentQueue.length === 0 ? (
          <div style={{ color: "#aaa", textAlign: "center", padding: "20px" }}>
            No containment requests pending approval
          </div>
        ) : (
          <div style={{ display: "grid", gap: "12px" }}>
            {containmentQueue.map((incident) => (
              <div key={incident.id} style={{
                background: "rgba(255,255,255,0.05)",
                padding: "12px",
                borderRadius: "8px",
                border: "1px solid rgba(255,255,255,0.1)"
              }}>
                <div style={{ color: "#fff", fontWeight: "bold", marginBottom: "8px" }}>
                  {incident.title}
                  {incident.readyForManagerReview && (
                    <span style={{
                      background: "#8b5cf6",
                      color: "white",
                      padding: "4px 10px",
                      borderRadius: "6px",
                      fontSize: "12px",
                      marginLeft: "10px"
                    }}>
                      🔍 Ready for Review
                    </span>
                  )}
                </div>
                <div style={{ color: "#aaa", fontSize: "12px", marginBottom: "8px" }}>
                  <div>Action Taken: {incident.containmentActionTaken || "Unknown"}</div>
                  <div>Completed At: {incident.containmentCompletedAt?.toDate?.()?.toLocaleString() || "Unknown"}</div>
                  <div>Assigned To: {incident.assignedTo || "Unknown"}</div>
                </div>
                <div style={{ display: "flex", gap: "8px" }}>
                  <button 
                    disabled={!authorized}
                    title={!authorized ? "Incident locked by SOC Manager" : ""}
                    style={{ 
                      padding: "6px 12px", 
                      borderRadius: "4px", 
                      background: "var(--success)", 
                      color: "#fff", 
                      opacity: !authorized ? 0.4 : 1,
                      cursor: !authorized ? "not-allowed" : "pointer"
                    }}
                    onClick={() => approveContainment(incident.id)}
                  >
                    Approve Containment
                  </button>
                  <button 
                    disabled={!authorized}
                    title={!authorized ? "Incident locked by SOC Manager" : ""}
                    style={{ 
                      padding: "6px 12px", 
                      borderRadius: "4px", 
                      background: "rgba(239,68,68,0.2)", 
                      color: "#fff", 
                      border: "1px solid rgba(239,68,68,0.3)",
                      cursor: "pointer"
                    }}
                    onClick={() => rejectContainment(incident.id)}
                  >
                    Reject Containment
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 4.5 - 🚨 Escalation Approval Queue */}
      <div style={glassPanel}>
        <h2 style={{ color: "#fff", marginBottom: "20px" }}>🚨 Escalation Approval Queue</h2>
        {escalationQueue.length === 0 ? (
          <div style={{ color: "#aaa", textAlign: "center", padding: "20px" }}>
            No escalation requests pending approval
          </div>
        ) : (
          <div style={{ display: "grid", gap: "12px" }}>
            {escalationQueue.map((incident) => (
              <div key={incident.id} style={{
                background: "rgba(255,255,255,0.05)",
                padding: "12px",
                borderRadius: "8px",
                border: "1px solid rgba(255,255,255,0.1)"
              }}>
                <div style={{ color: "#fff", fontWeight: "bold", marginBottom: "8px" }}>
                  {incident.title}
                  <span style={{
                    background: "#f59e0b",
                    color: "white",
                    padding: "4px 10px",
                    borderRadius: "6px",
                    fontSize: "12px",
                    marginLeft: "10px"
                  }}>
                    🚨 Escalation Requested
                  </span>
                </div>
                <div style={{ color: "#aaa", fontSize: "12px", marginBottom: "8px" }}>
                  <div>Severity: {incident.severity || "Unknown"}</div>
                  <div>Requested by: {incident.escalationRequestedBy || "Unknown"}</div>
                  <div>Requested at: {incident.escalationRequestedAt?.toDate?.()?.toLocaleString() || "Unknown"}</div>
                </div>
                <div style={{ display: "flex", gap: "8px" }}>
                  <button
                    onClick={() => approveEscalation(incident.id)}
                    style={{
                      padding: "6px 12px",
                      borderRadius: "4px",
                      background: "#4ade80",
                      color: "#fff",
                      border: "none",
                      cursor: "pointer"
                    }}
                  >
                    ✅ Approve Escalation
                  </button>
                  <button
                    onClick={() => denyEscalation(incident.id)}
                    style={{
                      padding: "6px 12px",
                      borderRadius: "4px",
                      background: "#ef4444",
                      color: "#fff",
                      border: "none",
                      cursor: "pointer"
                    }}
                  >
                    ❌ Deny Escalation
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* 6. Resolved Incidents Review Panel */}
      <div style={glassPanel}>
        <h2 style={{ color: "#fff", marginBottom: "20px" }}>✅ Resolved Incidents Review Panel</h2>
        <div style={{ display: "grid", gap: "12px" }}>
          {issues.filter(i => i.status === "resolved" && !i.isDeleted).slice(0, 5).map((incident) => (
            <div key={incident.id} style={{
              background: "rgba(255,255,255,0.05)",
              padding: "12px",
              borderRadius: "8px",
              border: "1px solid rgba(255,255,255,0.1)"
            }}>
              <div style={{ color: "#fff", fontWeight: "bold", marginBottom: "8px" }}>
                {incident.title}
              </div>
              <div style={{ color: "#aaa", fontSize: "12px", marginBottom: "12px" }}>
                Resolved: {incident.updatedAt?.toDate?.()?.toLocaleString() || "Unknown"}
              </div>
              <button 
                onClick={() => reopenIncident(incident.id)}
                style={{ 
                  padding: "6px 12px", 
                  borderRadius: "4px", 
                  background: "rgba(239,68,68,0.2)", 
                  color: "#fff", 
                  border: "1px solid rgba(239,68,68,0.3)",
                  cursor: "pointer"
                }}
              >
                Reopen Incident
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* 7. Incident Lifecycle Timeline */}
      <div style={glassPanel}>
        <h2 style={{ color: "#fff", marginBottom: "20px" }}>🕐 Incident Lifecycle Timeline</h2>
        <div style={{ display: "grid", gap: "12px" }}>
          {issues.slice(0, 3).map((incident) => (
            <div key={incident.id} style={{
              background: "rgba(255,255,255,0.05)",
              padding: "12px",
              borderRadius: "8px",
              border: "1px solid rgba(255,255,255,0.1)"
            }}>
              <div style={{ color: "#fff", fontWeight: "bold", marginBottom: "8px" }}>
                {incident.title}
              </div>
              <div style={{ color: "#aaa", fontSize: "12px" }}>
                {incident.statusHistory?.slice(-3).map((status, idx) => (
                  <div key={idx} style={{ marginBottom: "4px" }}>
                    <strong>{status.status}</strong> - {status.at?.toDate?.()?.toLocaleString() || "Unknown"}
                    {status.note && <div style={{ color: "#888", fontSize: "11px" }}>{status.note}</div>}
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 8. Analyst Performance Panel */}
      <div style={glassPanel}>
        <h2 style={{ color: "#fff", marginBottom: "20px" }}>📈 Analyst Performance Panel</h2>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: "16px" }}>
          <div style={statCard}>
            <div style={{ fontSize: "20px", fontWeight: "bold", color: "#4ade80" }}>
              {Math.round((overallStats.resolved / (overallStats.resolved + overallStats.open + overallStats.assigned + overallStats.inProgress)) * 100) || 0}%
            </div>
            <div style={{ color: "#aaa" }}>Resolution Rate</div>
          </div>
          <div style={statCard}>
            <div style={{ fontSize: "20px", fontWeight: "bold", color: "#ef4444" }}>
              {overallStats.breached}
            </div>
            <div style={{ color: "#aaa" }}>SLA Breaches</div>
          </div>
          <div style={statCard}>
            <div style={{ fontSize: "20px", fontWeight: "bold", color: "#f59e0b" }}>
              0
            </div>
            <div style={{ color: "#aaa" }}>Reopened Incidents</div>
          </div>
        </div>
      </div>

      {/* 9. SLA Risk Monitor */}
      <div style={glassPanel}>
        <h2 style={{ color: "#fff", marginBottom: "20px" }}>⚠️ SLA Risk Monitor</h2>
        {slaRiskIncidents.length === 0 ? (
          <div style={{ color: "#4ade80", textAlign: "center", padding: "20px" }}>
            ✅ All incidents within SLA
          </div>
        ) : (
          <div style={{ display: "grid", gap: "12px" }}>
            {slaRiskIncidents.map((incident) => (
              <div key={incident.id} style={{
                background: "rgba(245,158,11,0.1)",
                padding: "12px",
                borderRadius: "8px",
                border: "1px solid rgba(245,158,11,0.3)"
              }}>
                <div style={{ color: "#fff", fontWeight: "bold", marginBottom: "8px" }}>
                  ⚠ Risk of SLA Breach
                </div>
                <div style={{ color: "#fff" }}>
                  {incident.title}
                </div>
                <div style={{ color: "#aaa", fontSize: "12px" }}>
                  Created: {incident.createdAt?.toDate?.()?.toLocaleString() || "Unknown"}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
