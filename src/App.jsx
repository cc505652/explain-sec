import { useEffect, useState } from "react";
import { BrowserRouter as Router, Routes, Route, useNavigate, useLocation } from "react-router-dom";
import Login from "./Login";
import SubmitIssue from "./SubmitIssue";
import IssueList from "./IssueList";
import AnalystDashboard from "./AnalystDashboard"; // SOC Analyst Console
import AdminDashboard from "./AdminDashboard"; // Admin Dashboard
import SOCManager_CommandConsole from "./SOCManager_CommandConsole"; // SOC Manager Console
import SOCManagerDashboard from "./SOCManagerDashboard"; // SOC Manager Dashboard
import Logout from "./Logout";
import { auth, db } from "./firebase";
import { doc, getDoc, setDoc, serverTimestamp } from "firebase/firestore";
import { signOut } from "firebase/auth";

function AppContent() {
  const [role, setRole] = useState(null);
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => {
    const unsub = auth.onAuthStateChanged(async (user) => {
      if (!user) {
        setRole(null);
        return;
      }

      const userRef = doc(db, "users", user.uid);
      const snap = await getDoc(userRef);

      if (snap.exists()) {
        // Wait for user profile to load before routing
        const userData = snap.data();
        const userRole = userData.role;
        const userStatus = userData.status || 'active';
        
        // Check if user status allows login
        if (userStatus === 'suspended') {
          // Sign out the user and show error
          await signOut(auth);
          alert('Your account has been suspended. Please contact an administrator.');
          setRole(null);
          return;
        }
        
        if (userStatus === 'inactive') {
          // Sign out the user and show error
          await signOut(auth);
          alert('Your account is inactive. Please contact an administrator.');
          setRole(null);
          return;
        }
        
        setRole(userRole);
        
        // Role-based redirects - only redirect if not already on a valid route
        if (userRole === "admin" && location.pathname !== "/admin") {
          navigate("/admin");
        } else if (userRole === "soc_manager" && location.pathname !== "/soc-manager" && location.pathname !== "/command-console") {
          navigate("/soc-manager");
        } else if (userRole === "analyst" && location.pathname !== "/") {
          navigate("/");
        } else if (userRole === "student" && location.pathname !== "/") {
          navigate("/");
        } else if (userRole === "ir" && location.pathname !== "/") {
          navigate("/");
        } else if (userRole === "threat_hunter" && location.pathname !== "/") {
          navigate("/");
        } else if (userRole === "soc_l1" && location.pathname !== "/") {
          navigate("/");
        } else if (userRole === "soc_l2" && location.pathname !== "/") {
          navigate("/");
        }
      } else {
        // First-time login → default to student
        // BUG FIX #7: include team and analystLevel so AnalystDashboard gets correct context
        await setDoc(userRef, {
          role: "student",
          team: "student",
          analystLevel: null,
          status: "active",
          createdAt: serverTimestamp()
        });
        setRole("student");
        navigate("/");
      }
    });

    return () => unsub();
  }, [navigate, location]);

  if (!role) {
    return <Login onLogin={() => {}} />;
  }

  console.log("CURRENT USER ROLE:", role);

  return (
    <div style={{ display: "flex", flexDirection: "column", minHeight: "100vh" }}>
      <div style={{ flex: 1, padding: "2rem" }}>
        <Routes>
          <Route path="/admin" element={<AdminDashboard />} />
          <Route path="/soc-manager" element={<SOCManagerDashboard />} />
          <Route path="/command-console" element={<SOCManager_CommandConsole />} />
        </Routes>

        {role === "student" && (
          <>
            <SubmitIssue />
            <hr />
            <IssueList />
          </>
        )}

        {/* SOC ANALYST CONSOLE - For all operational roles */}
        {(role === "analyst" || role === "ir" || role === "threat_hunter" || role === "soc_l1" || role === "soc_l2") && (
          <AnalystDashboard />
        )}

        {/* SOC MANAGER CONSOLE */}
        {role === "admin" && null}

      </div>
      <Logout />
    </div>
  );
}

function App() {
  return (
    <Router>
      <AppContent />
    </Router>
  );
}

export default App;
