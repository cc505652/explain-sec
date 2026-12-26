import { signOut } from "firebase/auth";
import { auth } from "./firebase";

export default function Logout() {
  const handleLogout = async () => {
    await signOut(auth);
    // AuthProvider.onAuthStateChanged detects sign-out and renders Login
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

