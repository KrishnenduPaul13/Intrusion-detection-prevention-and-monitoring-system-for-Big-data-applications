/**
 * Attack Log Routes — GET /api/attacks
 */
const express = require('express');
const router = express.Router();
const supabase = require('../config/db');

// GET /api/attacks — List attack logs with pagination
router.get('/', async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 50;
        const offset = (page - 1) * limit;

        const { data, error, count } = await supabase
            .from('attack_logs')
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

// GET /api/attacks/types — Attack type distribution
router.get('/types', async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('attack_logs')
            .select('attack_type');

        if (error) throw error;

        // Aggregate counts by type
        const distribution = {};
        (data || []).forEach((row) => {
            const t = row.attack_type || 'unknown';
            distribution[t] = (distribution[t] || 0) + 1;
        });

        res.json({ success: true, data: distribution });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

// GET /api/attacks/recent — Recent attacks
router.get('/recent', async (req, res) => {
    try {
        const limit = parseInt(req.query.limit) || 20;

        const { data, error } = await supabase
            .from('attack_logs')
            .select('*')
            .order('created_at', { ascending: false })
            .limit(limit);

        if (error) throw error;
        res.json({ success: true, data });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

// POST /api/attacks — Insert attack log(s)
router.post('/', async (req, res) => {
    try {
        const records = Array.isArray(req.body) ? req.body : [req.body];

        const { data, error } = await supabase
            .from('attack_logs')
            .insert(records)
            .select();

        if (error) throw error;
        res.json({ success: true, inserted: data.length });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

module.exports = router;
