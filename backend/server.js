/**
 * =============================================================
 *  Real-Time IDS — Backend API Server
 * =============================================================
 *  Express + Socket.io server backed by Supabase (PostgreSQL).
 *  Serves traffic logs, attack data, alerts, and aggregate stats.
 *  Broadcasts real-time attack events via WebSocket.
 * =============================================================
 */

require('dotenv').config();
const express = require('express');
const http = require('http');
const cors = require('cors');
const { Server } = require('socket.io');
const supabase = require('./config/db');

// ── Express setup ───────────────────────────
const app = express();
const server = http.createServer(app);

app.use(cors());
app.use(express.json({ limit: '10mb' }));

// ── Socket.io setup ─────────────────────────
const io = new Server(server, {
    cors: { origin: '*', methods: ['GET', 'POST'] },
});

io.on('connection', (socket) => {
    console.log(`  🔌 Client connected: ${socket.id}`);
    socket.on('disconnect', () => {
        console.log(`  🔌 Client disconnected: ${socket.id}`);
    });
});

// Make io accessible to routes
app.set('io', io);

// ── Routes ──────────────────────────────────
app.use('/api/auth', require('./routes/auth'));
app.use('/api/traffic', require('./routes/traffic'));
app.use('/api/attacks', require('./routes/attacks'));
app.use('/api/alerts', require('./routes/alerts'));
app.use('/api/stats', require('./routes/stats'));

// Health check
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// ── Start ───────────────────────────────────
const PORT = process.env.PORT || 5000;

server.listen(PORT, () => {
    console.log(`\n${'═'.repeat(55)}`);
    console.log(`  🛡️   IDS Backend API Server`);
    console.log(`${'═'.repeat(55)}`);
    console.log(`  Port      : ${PORT}`);
    console.log(`  WebSocket : ws://localhost:${PORT}`);
    console.log(`  Health    : http://localhost:${PORT}/api/health`);
    console.log(`${'═'.repeat(55)}\n`);
});
