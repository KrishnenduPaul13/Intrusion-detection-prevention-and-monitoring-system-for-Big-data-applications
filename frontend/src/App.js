import React, { useState, useEffect, useCallback } from 'react';
import './App.css';
import Dashboard from './components/Dashboard';
import AuthPage from './components/AuthPage';
import {
    connectSocket,
    disconnectSocket,
    fetchStats,
    getAuthToken,
    getStoredUser,
    setAuthToken,
    setStoredUser,
    checkSession,
} from './services/api';

function App() {
    const [user, setUser] = useState(null);
    const [authChecked, setAuthChecked] = useState(false);
    const [connected, setConnected] = useState(false);
    const [alerts, setAlerts] = useState([]);
    const [stats, setStats] = useState(null);
    const [currentTime, setCurrentTime] = useState(new Date());

    // Check for existing session on mount
    useEffect(() => {
        const verifySession = async () => {
            const token = getAuthToken();
            const storedUser = getStoredUser();

            if (token && storedUser) {
                try {
                    const res = await checkSession();
                    if (res.data?.success) {
                        setUser(res.data.user || storedUser);
                    } else {
                        // Token expired/invalid
                        setAuthToken(null);
                        setStoredUser(null);
                    }
                } catch {
                    // Token invalid — clear it
                    setAuthToken(null);
                    setStoredUser(null);
                }
            }
            setAuthChecked(true);
        };

        verifySession();
    }, []);

    // Handle login
    const handleLogin = (userData, token) => {
        setUser(userData);
    };

    // Handle logout
    const handleLogout = () => {
        setAuthToken(null);
        setStoredUser(null);
        setUser(null);
        setStats(null);
        setAlerts([]);
        disconnectSocket();
    };

    // Real-time attack handler
    const handleAttackDetected = useCallback((attack) => {
        setAlerts((prev) => [attack, ...prev].slice(0, 50));
    }, []);

    // WebSocket connection (only when authenticated)
    useEffect(() => {
        if (!user) return;

        const socket = connectSocket(handleAttackDetected);
        socket.on('connect', () => setConnected(true));
        socket.on('disconnect', () => setConnected(false));

        return () => disconnectSocket();
    }, [user, handleAttackDetected]);

    // Fetch stats periodically (only when authenticated)
    useEffect(() => {
        if (!user) return;

        const loadStats = async () => {
            try {
                const res = await fetchStats();
                if (res.data?.success) setStats(res.data.data);
            } catch (err) {
                console.log('Stats fetch error — backend may be offline');
            }
        };

        loadStats();
        const interval = setInterval(loadStats, 5000);
        return () => clearInterval(interval);
    }, [user]);

    // Clock
    useEffect(() => {
        const timer = setInterval(() => setCurrentTime(new Date()), 1000);
        return () => clearInterval(timer);
    }, []);

    // Show a loading spinner while checking auth
    if (!authChecked) {
        return (
            <div className="app auth-loading">
                <div className="auth-loading-spinner" />
                <p className="auth-loading-text">Verifying session...</p>
            </div>
        );
    }

    // If not logged in, show the auth page
    if (!user) {
        return <AuthPage onLogin={handleLogin} />;
    }

    return (
        <div className="app">
            {/* Header */}
            <header className="app-header">
                <div className="header-left">
                    <div className="header-logo">🛡️</div>
                    <div>
                        <div className="header-title">Intrusion Detection System</div>
                        <div className="header-subtitle">REAL-TIME SECURITY MONITORING</div>
                    </div>
                </div>
                <div className="header-right">
                    <div className={`status-badge ${connected ? 'online' : 'offline'}`}>
                        <span className="status-dot"></span>
                        {connected ? 'LIVE' : 'OFFLINE'}
                    </div>
                    <div className="timestamp">
                        {currentTime.toLocaleTimeString('en-US', { hour12: false })}
                    </div>
                    <div className="user-info">
                        <span className="user-email">{user.email}</span>
                    </div>
                    <button className="logout-btn" onClick={handleLogout}>
                        Logout
                    </button>
                </div>
            </header>

            {/* Dashboard */}
            <Dashboard stats={stats} alerts={alerts} />
        </div>
    );
}

export default App;
