/**
 * Alert Routes — GET /api/alerts
 */
const express = require('express');
const router = express.Router();
const supabase = require('../config/db');

// GET /api/alerts — List alerts with pagination
router.get('/', async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 50;
        const offset = (page - 1) * limit;

        const { data, error, count } = await supabase
            .from('alerts')
            .select('*', { count: 'exact' })
            .order('created_at', { ascending: false })
            .range(offset, offset + limit - 1);

        if (error) throw error;

        res.json({
            success: true,
            data,
            pagination: { page, limit, total: count },
        });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

// GET /api/alerts/recent — Recent alerts for dashboard feed
router.get('/recent', async (req, res) => {
    try {
        const limit = parseInt(req.query.limit) || 10;

        const { data, error } = await supabase
            .from('alerts')
            .select('*')
            .order('created_at', { ascending: false })
            .limit(limit);

        if (error) throw error;
        res.json({ success: true, data });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

// POST /api/alerts/new — Receive alert from Python alert system + broadcast via WebSocket
router.post('/new', async (req, res) => {
    try {
        const alert = req.body;

        const { data, error } = await supabase
            .from('alerts')
            .insert([alert])
            .select();

        if (error) throw error;

        // Broadcast to all connected WebSocket clients
        const io = req.app.get('io');
        if (io) {
            io.emit('attack_detected', {
                ...alert,
                id: data?.[0]?.id,
                created_at: data?.[0]?.created_at || new Date().toISOString(),
            });
        }

        res.json({ success: true, alert: data?.[0] });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

module.exports = router;
