import { useEffect, useState } from "react";
import { BrowserRouter as Router, Routes, Route, useNavigate, useLocation } from "react-router-dom";
import Login from "./Login";
import SubmitIssue from "./SubmitIssue";
import IssueList from "./IssueList";
import AnalystDashboard from "./AnalystDashboard"; // SOC Analyst Console
import SOCManager_CommandConsole from "./SOCManager_CommandConsole"; // SOC Manager Console
import SOCManagerDashboard from "./SOCManagerDashboard"; // SOC Manager Dashboard
import Logout from "./Logout";
import { auth, db } from "./firebase";
import { doc, getDoc, setDoc, serverTimestamp } from "firebase/firestore";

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
        const userRole = snap.data().role;
        setRole(userRole);
        
        // Role-based redirects - only from root or login
        if (userRole === "soc_manager" && (location.pathname === "/" || location.pathname === "/login")) {
          navigate("/soc-manager");
        }
      } else {
        // First-time login → default to student
        await setDoc(userRef, {
          role: "student",
          createdAt: serverTimestamp()
        });
        setRole("student");
      }
    });

    return () => unsub();
  }, [navigate, location.pathname]);

  if (!role) {
    return <Login onLogin={() => {}} />;
  }

  console.log("CURRENT USER ROLE:", role);

  return (
    <div style={{ display: "flex", flexDirection: "column", minHeight: "100vh" }}>
      <div style={{ flex: 1, padding: "2rem" }}>
        <Routes>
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

        {/* SOC ANALYST CONSOLE */}
        {role === "analyst" && (
          <AnalystDashboard />
        )}

        {/* SOC MANAGER CONSOLE */}
        {role === "admin" && (
          <SOCManager_CommandConsole />
        )}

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
