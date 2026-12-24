// src/Login.jsx
import React, { useState } from 'react';
import { signInWithEmailAndPassword, createUserWithEmailAndPassword, updateProfile } from "firebase/auth";
import { auth, db } from "./firebase"; // Importing auth from your firebase file
import { doc, setDoc, serverTimestamp, getDoc } from "firebase/firestore";
import { normalizeRole } from './utils/normalizeRole';

const Login = ({ onLoginSuccess }) => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(''); // State to handle error messages
  const [loading, setLoading] = useState(false);
  const [creatingUser, setCreatingUser] = useState(false);

  // Quick test user creation for development
  const createTestUser = async (testEmail, testPassword, testRole, testDisplayName) => {
    try {
      setCreatingUser(true);
      const userCredential = await createUserWithEmailAndPassword(auth, testEmail, testPassword);

      await updateProfile(userCredential.user, {
        displayName: testDisplayName
      });

      // Normalize role before saving
      const normalizedRole = normalizeRole(testRole);
      await setDoc(doc(db, "users", userCredential.user.uid), {
        role: normalizedRole,
        createdAt: serverTimestamp(),
        email: testEmail,
        displayName: testDisplayName
      });

      console.log(`✅ ${normalizedRole} user created: ${testEmail}`);
      return userCredential.user;
    } catch (error) {
      console.error("Error creating test user:", error);
      throw error;
    } finally {
      setCreatingUser(false);
    }
  };

  const quickLogin = async (role) => {
    setError('');
    setLoading(true);

    try {
      let testEmail, testPassword;

      if (role === 'admin') {
        testEmail = 'admin@test.com';
        testPassword = 'test1234';
      } else if (role === 'analyst') {
        testEmail = 'analyst@test.com';
        testPassword = 'Test@1234';
      } else if (role === 'student') {
        testEmail = 'student@test.com';
        testPassword = 'test1234';
      }

      // Try to login first
      try {
        const userCredential = await signInWithEmailAndPassword(auth, testEmail, testPassword);
        console.log("Logged in as:", userCredential.user.email);

        // Check if user document exists and has correct role
        const userDoc = await getDoc(doc(db, "users", userCredential.user.uid));
        if (!userDoc.exists()) {
          console.log("User document missing, creating with role:", role);
          await setDoc(doc(db, "users", userCredential.user.uid), {
            role: normalizeRole(role),
            createdAt: serverTimestamp(),
            email: testEmail,
            displayName: role === 'analyst' ? 'SOC Analyst' : role === 'admin' ? 'SOC Manager' : 'Test Student'
          });
        } else {
          // User exists - check if role needs updating but don't overwrite other fields
          const existingData = userDoc.data();
          if (existingData.role !== normalizeRole(role)) {
            console.log("User role mismatch, updating role only...");
            await setDoc(doc(db, "users", userCredential.user.uid), {
              role: normalizeRole(role)
            }, { merge: true });
          }
        }

        setEmail('');
        setPassword('');
        if (onLoginSuccess) {
          onLoginSuccess(userCredential.user);
        } else {
          window.location.reload();
        }
        return;
      } catch (loginError) {
        console.log("Login failed:", loginError.code);

        // If user doesn't exist, create it
        if (loginError.code === 'auth/user-not-found') {
          console.log(`User ${testEmail} not found, creating...`);
          const testDisplayName = role === 'analyst' ? 'SOC Analyst' : role === 'admin' ? 'SOC Manager' : 'Test Student';

          const newUser = await createTestUser(testEmail, testPassword, role, testDisplayName);

          if (onLoginSuccess) {
            onLoginSuccess(newUser);
          } else {
            window.location.reload();
          }
          return;
        }

        // If user exists but wrong password, show error
        if (loginError.code === 'auth/wrong-password' || loginError.code === 'auth/invalid-credential') {
          setError(`Login failed for ${testEmail}. The account may exist with a different password. Please try manual login or contact admin.`);
          return;
        }

        // If email already exists during user creation, just try to login again
        if (loginError.code === 'auth/email-already-in-use') {
          console.log("User already exists, trying login again...");
          try {
            const userCredential = await signInWithEmailAndPassword(auth, testEmail, testPassword);
            console.log("Second login attempt successful:", userCredential.user.email);

            // Ensure user document has correct role - only update role if needed
            const userDoc = await getDoc(doc(db, "users", userCredential.user.uid));
            if (!userDoc.exists()) {
              await setDoc(doc(db, "users", userCredential.user.uid), {
                role: normalizeRole(role),
                createdAt: serverTimestamp(),
                email: testEmail,
                displayName: role === 'analyst' ? 'SOC Analyst' : role === 'admin' ? 'SOC Manager' : 'Test Student'
              });
            } else {
              const existingData = userDoc.data();
              if (existingData.role !== normalizeRole(role)) {
                await setDoc(doc(db, "users", userCredential.user.uid), {
                  role: normalizeRole(role)
                }, { merge: true });
              }
            }

            setEmail('');
            setPassword('');
            if (onLoginSuccess) {
              onLoginSuccess(userCredential.user);
            } else {
              window.location.reload();
            }
            return;
          } catch (secondLoginError) {
            console.error("Second login attempt failed:", secondLoginError);
            setError(`Account exists but login failed. Please use manual login with correct password.`);
            return;
          }
        }

        throw loginError;
      }
    } catch (err) {
      console.error("Quick Login Error:", err.message);
      setError("Login failed. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  // Reset admin user utility
  const resetAdminUser = async () => {
    setError('');
    setCreatingUser(true);

    try {
      const testEmail = 'admin@test.com';
      const testPassword = 'test1234';

      // Try to delete existing user (not possible with client SDK, so we'll just create with correct role)
      console.log("Attempting to create/reset admin user...");

      try {
        const userCredential = await createUserWithEmailAndPassword(auth, testEmail, testPassword);

        await updateProfile(userCredential.user, {
          displayName: 'SOC Manager'
        });

        await setDoc(doc(db, "users", userCredential.user.uid), {
          role: 'admin',
          createdAt: serverTimestamp(),
          email: testEmail,
          displayName: 'SOC Manager'
        });

        console.log("✅ Admin user created successfully");

        // Auto-login after creation
        if (onLoginSuccess) {
          onLoginSuccess(userCredential.user);
        } else {
          window.location.reload();
        }

      } catch (createError) {
        if (createError.code === 'auth/email-already-in-use') {
          // User exists, try to login and update role only if needed
          try {
            const userCredential = await signInWithEmailAndPassword(auth, testEmail, testPassword);
            console.log("Admin login successful, checking role...");

            const userDoc = await getDoc(doc(db, "users", userCredential.user.uid));
            if (!userDoc.exists()) {
              await setDoc(doc(db, "users", userCredential.user.uid), {
                role: normalizeRole('admin'),
                createdAt: serverTimestamp(),
                email: testEmail,
                displayName: 'SOC Manager'
              });
            } else {
              const existingData = userDoc.data();
              if (existingData.role !== normalizeRole('admin')) {
                await setDoc(doc(db, "users", userCredential.user.uid), {
                  role: normalizeRole('admin'),
                  displayName: 'SOC Manager'
                }, { merge: true });
              }
            }

            if (onLoginSuccess) {
              onLoginSuccess(userCredential.user);
            } else {
              window.location.reload();
            }

          } catch (loginError) {
            console.error("Admin login failed:", loginError);
            setError("Admin user exists but password is different. Please use manual login or contact admin.");
          }
        } else {
          throw createError;
        }
      }

    } catch (error) {
      console.error("Reset admin user failed:", error);
      setError("Failed to reset admin user.");
    } finally {
      setCreatingUser(false);
    }
  };

  const handleLogin = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      // 1. Attempt to sign in with Firebase
      const userCredential = await signInWithEmailAndPassword(auth, email, password);
      console.log("Logged in as:", userCredential.user.email);

      // 2. Clear inputs
      setEmail('');
      setPassword('');

      // 3. Notify App.jsx (or Redirect) that login succeeded
      // If you are using React Router, use: navigate('/dashboard')
      if (onLoginSuccess) {
        onLoginSuccess(userCredential.user);
      } else {
        // Fallback if no prop is passed (common in simple apps)
        window.location.reload();
      }

    } catch (err) {
      console.error("Login Error:", err.message);
      // Show a friendly error message
      setError("Invalid Email or Password. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{
      minHeight: '100vh',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      padding: '1rem'
    }}>

      {/* The Glass Card */}
      <div className="glass-panel" style={{ width: '100%', maxWidth: '420px', padding: '2.5rem' }}>

        {/* Header / Logo */}
        <div style={{ textAlign: 'center', marginBottom: '2rem' }}>
          <div style={{
            width: '60px', height: '60px',
            background: 'var(--primary)',
            borderRadius: '16px',
            margin: '0 auto 1rem',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            boxShadow: '0 0 20px var(--primary-glow)'
          }}>
            <span className="material-symbols-rounded" style={{ fontSize: '32px', color: 'white' }}>grid_view</span>
          </div>
          <h2 style={{ fontSize: '1.8rem', marginBottom: '0.5rem' }}>Security Operations Login</h2>
          <p style={{ color: 'var(--text-muted)' }}>Access the Cyber Incident Response Platform</p>
        </div>

        {/* Error Message Alert */}
        {error && (
          <div style={{
            background: 'rgba(239, 68, 68, 0.2)',
            border: '1px solid var(--danger)',
            color: '#fca5a5',
            padding: '10px',
            borderRadius: '8px',
            marginBottom: '1rem',
            fontSize: '0.9rem',
            textAlign: 'center'
          }}>
            <span className="material-symbols-rounded" style={{ verticalAlign: 'middle', fontSize: '16px', marginRight: '5px' }}>error</span>
            {error}
          </div>
        )}

        {/* Form */}
        <form onSubmit={handleLogin}>
          <div style={{ marginBottom: '1.5rem' }}>
            <label>Email Address</label>
            <input
              type="email"
              placeholder="admin@test.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
          </div>

          <div style={{ marginBottom: '1.5rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '6px' }}>
              <label style={{ marginBottom: 0 }}>Password</label>
              <a href="#" style={{ fontSize: '0.85rem', color: 'var(--primary)', textDecoration: 'none' }}>Forgot?</a>
            </div>
            <input
              type="password"
              placeholder="••••••••"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>

          <button type="submit" className="btn-primary" disabled={loading || creatingUser}>
            {loading ? 'Authenticating...' : creatingUser ? 'Creating User...' : 'Sign In'}
            {!loading && !creatingUser && <span className="material-symbols-rounded">arrow_forward</span>}
          </button>
        </form>

        {/* Quick Login Buttons for Testing */}
        <div style={{ marginTop: '2rem', paddingTop: '1rem', borderTop: '1px solid rgba(255,255,255,0.1)' }}>
          <p style={{ textAlign: 'center', fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '1rem' }}>
            Quick Login (Test Accounts)
          </p>
          <div style={{ display: 'grid', gap: '0.5rem' }}>
            <button
              onClick={() => quickLogin('admin')}
              disabled={loading || creatingUser}
              style={{
                background: 'rgba(25, 118, 210, 0.2)',
                border: '1px solid rgba(25, 118, 210, 0.5)',
                color: '#64b5f6',
                padding: '8px 12px',
                borderRadius: '8px',
                fontSize: '0.85rem',
                cursor: loading || creatingUser ? 'not-allowed' : 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '6px'
              }}
            >
              <span className="material-symbols-rounded" style={{ fontSize: '16px' }}>security</span>
              Login as Admin (admin@test.com)
            </button>

            <button
              onClick={() => quickLogin('analyst')}
              disabled={loading || creatingUser}
              style={{
                background: 'rgba(211, 47, 47, 0.2)',
                border: '1px solid rgba(211, 47, 47, 0.5)',
                color: '#ef5350',
                padding: '8px 12px',
                borderRadius: '8px',
                fontSize: '0.85rem',
                cursor: loading || creatingUser ? 'not-allowed' : 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '6px'
              }}
            >
              <span className="material-symbols-rounded" style={{ fontSize: '16px' }}>admin_panel_settings</span>
              Login as Analyst (analyst@test.com)
            </button>

            <button
              onClick={resetAdminUser}
              disabled={loading || creatingUser}
              style={{
                background: 'rgba(156, 39, 176, 0.2)',
                border: '1px solid rgba(156, 39, 176, 0.5)',
                color: '#ba68c8',
                padding: '6px 12px',
                borderRadius: '8px',
                fontSize: '0.75rem',
                cursor: loading || creatingUser ? 'not-allowed' : 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '6px'
              }}
            >
              <span className="material-symbols-rounded" style={{ fontSize: '14px' }}>refresh</span>
              Reset Admin User
            </button>

            <button
              onClick={() => quickLogin('student')}
              disabled={loading || creatingUser}
              style={{
                background: 'rgba(56, 142, 60, 0.2)',
                border: '1px solid rgba(56, 142, 60, 0.5)',
                color: '#81c784',
                padding: '8px 12px',
                borderRadius: '8px',
                fontSize: '0.85rem',
                cursor: loading || creatingUser ? 'not-allowed' : 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '6px'
              }}
            >
              <span className="material-symbols-rounded" style={{ fontSize: '16px' }}>school</span>
              Login as Student (student@test.com)
            </button>
          </div>
        </div>

        {/* Footer */}
        <div style={{ textAlign: 'center', marginTop: '2rem' }}>
          <p style={{ fontSize: '0.8rem', color: '#475569', marginBottom: '0.5rem' }}>
            <span className="material-symbols-rounded" style={{ fontSize: '12px', verticalAlign: 'middle' }}>lock</span>
            &nbsp; SOC Secure Access • Authorized Security Personnel Only
          </p>
          <div style={{
            fontSize: '0.7rem',
            color: 'var(--text-muted)',
            padding: '0.5rem',
            background: 'rgba(255,255,255,0.05)',
            borderRadius: '6px',
            marginTop: '0.5rem'
          }}>
            <div style={{ fontWeight: 'bold', marginBottom: '4px' }}>Test Credentials:</div>
            <div>🔷 Admin: admin@test.com / test1234</div>
            <div>🔴 Analyst: analyst@test.com / Test@1234</div>
            <div>🟢 Student: student@test.com / test1234</div>
            <div style={{ marginTop: '4px', fontSize: '0.6rem', opacity: 0.7 }}>
              💡 If admin login fails, use "Reset Admin User" button
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Login;