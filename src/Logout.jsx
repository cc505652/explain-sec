import { signOut } from "firebase/auth";
import { auth } from "./firebase";
import { logSecurityEvent, AUDIT_ACTIONS } from "./security/auditEngine";

export default function Logout() {
  const handleLogout = async () => {
    // Capture actor info before signOut clears auth.currentUser
    const actorId = auth.currentUser?.uid || "unknown";

    await signOut(auth);
    // AuthProvider.onAuthStateChanged detects sign-out and renders Login

    // ── Audit: logout (fire-and-forget) ──
    logSecurityEvent({
      actorId: actorId,
      actorRole: "unknown",
      action: AUDIT_ACTIONS.LOGOUT,
    });
  };

  return (
    <div style={{ 
      position: 'fixed', 
      bottom: '2rem', 
      right: '2rem', 
      zIndex: 1000 
    }}>
      <button 
        onClick={handleLogout} 
        data-testid="logout-button"
        className="btn-primary" 
        style={{ 
          width: 'auto', 
          padding: '8px 16px', 
          fontSize: '0.9rem' 
        }}
      >
        Logout
      </button>
    </div>
  );
}

