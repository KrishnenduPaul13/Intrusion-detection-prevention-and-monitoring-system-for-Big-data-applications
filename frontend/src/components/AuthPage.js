import React, { useState } from 'react';
import './AuthPage.css';
import { loginUser, signupUser, setAuthToken, setStoredUser } from '../services/api';

function AuthPage({ onLogin }) {
    const [isLogin, setIsLogin] = useState(true);
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [name, setName] = useState('');
    const [error, setError] = useState('');
    const [success, setSuccess] = useState('');
    const [loading, setLoading] = useState(false);

    const handleSubmit = async (e) => {
        e.preventDefault();
        setError('');
        setSuccess('');
        setLoading(true);

        try {
            let res;
            if (isLogin) {
                res = await loginUser(email, password);
            } else {
                res = await signupUser(email, password, name);
            }

            const { user, session, requiresConfirmation } = res.data;

            // If email confirmation is required (no service key configured)
            if (requiresConfirmation) {
                setSuccess(res.data.message || 'Account created! Check your email to confirm, then log in.');
                setIsLogin(true);
                setPassword('');
                return;
            }

            if (session?.access_token) {
                setAuthToken(session.access_token);
                setStoredUser(user);
                onLogin(user, session.access_token);
            } else if (!isLogin) {
                // Supabase may require email confirmation
                setSuccess('Account created! Check your email to confirm, then log in.');
                setIsLogin(true);
                setPassword('');
            }
        } catch (err) {
            const msg = err.response?.data?.error || err.message || 'Something went wrong';
            setError(msg);
        } finally {
            setLoading(false);
        }
    };

    const toggleMode = () => {
        setIsLogin(!isLogin);
        setError('');
        setSuccess('');
    };

    return (
        <div className="auth-page">
            {/* Animated background grid */}
            <div className="auth-bg-grid" />
            <div className="auth-bg-glow auth-bg-glow-1" />
            <div className="auth-bg-glow auth-bg-glow-2" />

            <div className="auth-container">
                {/* Logo & Title */}
                <div className="auth-brand">
                    <div className="auth-logo">🛡️</div>
                    <h1 className="auth-title">Intrusion Detection System</h1>
                    <p className="auth-subtitle">REAL-TIME SECURITY MONITORING</p>
                </div>

                {/* Auth Card */}
                <div className="auth-card">
                    <div className="auth-card-header">
                        <h2 className="auth-card-title">
                            {isLogin ? 'Welcome Back' : 'Create Account'}
                        </h2>
                        <p className="auth-card-desc">
                            {isLogin
                                ? 'Sign in to access the security dashboard'
                                : 'Register for a new account'}
                        </p>
                    </div>

                    <form onSubmit={handleSubmit} className="auth-form">
                        {!isLogin && (
                            <div className="auth-field">
                                <label className="auth-label" htmlFor="auth-name">
                                    Full Name
                                </label>
                                <div className="auth-input-wrapper">
                                    <span className="auth-input-icon">👤</span>
                                    <input
                                        id="auth-name"
                                        type="text"
                                        className="auth-input"
                                        placeholder="Enter your name"
                                        value={name}
                                        onChange={(e) => setName(e.target.value)}
                                        autoComplete="name"
                                    />
                                </div>
                            </div>
                        )}

                        <div className="auth-field">
                            <label className="auth-label" htmlFor="auth-email">
                                Email Address
                            </label>
                            <div className="auth-input-wrapper">
                                <span className="auth-input-icon">✉️</span>
                                <input
                                    id="auth-email"
                                    type="email"
                                    className="auth-input"
                                    placeholder="you@example.com"
                                    value={email}
                                    onChange={(e) => setEmail(e.target.value)}
                                    required
                                    autoComplete="email"
                                />
                            </div>
                        </div>

                        <div className="auth-field">
                            <label className="auth-label" htmlFor="auth-password">
                                Password
                            </label>
                            <div className="auth-input-wrapper">
                                <span className="auth-input-icon">🔒</span>
                                <input
                                    id="auth-password"
                                    type="password"
                                    className="auth-input"
                                    placeholder={isLogin ? 'Enter your password' : 'Min 6 characters'}
                                    value={password}
                                    onChange={(e) => setPassword(e.target.value)}
                                    required
                                    minLength={6}
                                    autoComplete={isLogin ? 'current-password' : 'new-password'}
                                />
                            </div>
                        </div>

                        {error && (
                            <div className="auth-message auth-error">
                                <span>⚠️</span> {error}
                            </div>
                        )}

                        {success && (
                            <div className="auth-message auth-success">
                                <span>✅</span> {success}
                            </div>
                        )}

                        <button
                            type="submit"
                            className="auth-submit"
                            disabled={loading}
                        >
                            {loading ? (
                                <span className="auth-spinner" />
                            ) : isLogin ? (
                                'Sign In'
                            ) : (
                                'Create Account'
                            )}
                        </button>
                    </form>

                    <div className="auth-footer">
                        <span className="auth-footer-text">
                            {isLogin ? "Don't have an account?" : 'Already have an account?'}
                        </span>
                        <button className="auth-toggle" onClick={toggleMode}>
                            {isLogin ? 'Sign Up' : 'Sign In'}
                        </button>
                    </div>
                </div>

                <p className="auth-security-note">
                    🔐 Secured with end-to-end encryption
                </p>
            </div>
        </div>
    );
}

export default AuthPage;
