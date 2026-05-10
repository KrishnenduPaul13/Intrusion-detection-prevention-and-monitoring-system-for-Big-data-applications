import axios from 'axios';
import { io } from 'socket.io-client';

const API_BASE = process.env.REACT_APP_API_URL || 'http://localhost:5001';

// ── Token management ──
export const getAuthToken = () => localStorage.getItem('ids_token');
export const setAuthToken = (token) => {
    if (token) {
        localStorage.setItem('ids_token', token);
    } else {
        localStorage.removeItem('ids_token');
    }
};
export const getStoredUser = () => {
    try {
        const user = localStorage.getItem('ids_user');
        return user ? JSON.parse(user) : null;
    } catch {
        return null;
    }
};
export const setStoredUser = (user) => {
    if (user) {
        localStorage.setItem('ids_user', JSON.stringify(user));
    } else {
        localStorage.removeItem('ids_user');
    }
};

// ── Axios instance ──
const api = axios.create({
    baseURL: `${API_BASE}/api`,
    timeout: 10000,
    headers: { 'Content-Type': 'application/json' },
});

// Attach Authorization header automatically
api.interceptors.request.use((config) => {
    const token = getAuthToken();
    if (token) {
        config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
});

// ── Auth API ──
export const loginUser = (email, password) =>
    api.post('/auth/login', { email, password });

export const signupUser = (email, password, name) =>
    api.post('/auth/signup', { email, password, name });

export const checkSession = () => api.get('/auth/me');

export const logoutUser = () => api.post('/auth/logout');

// ── Data API calls ──
export const fetchStats = () => api.get('/stats');
export const fetchTraffic = (page = 1, limit = 50) =>
    api.get(`/traffic?page=${page}&limit=${limit}`);
export const fetchRecentTraffic = (limit = 20) =>
    api.get(`/traffic/recent?limit=${limit}`);
export const fetchAttacks = (page = 1, limit = 50) =>
    api.get(`/attacks?page=${page}&limit=${limit}`);
export const fetchAttackTypes = () => api.get('/attacks/types');
export const fetchRecentAttacks = (limit = 20) =>
    api.get(`/attacks/recent?limit=${limit}`);
export const fetchAlerts = (page = 1, limit = 50) =>
    api.get(`/alerts?page=${page}&limit=${limit}`);
export const fetchRecentAlerts = (limit = 10) =>
    api.get(`/alerts/recent?limit=${limit}`);

// ── WebSocket ──
let socket = null;

export const connectSocket = (onAttackDetected) => {
    socket = io(API_BASE, { transports: ['websocket', 'polling'] });

    socket.on('connect', () => {
        console.log('🔌 WebSocket connected:', socket.id);
    });

    socket.on('attack_detected', (data) => {
        console.log('🚨 Attack detected:', data);
        if (onAttackDetected) onAttackDetected(data);
    });

    socket.on('disconnect', () => {
        console.log('🔌 WebSocket disconnected');
    });

    return socket;
};

export const disconnectSocket = () => {
    if (socket) {
        socket.disconnect();
        socket = null;
    }
};

export default api;
