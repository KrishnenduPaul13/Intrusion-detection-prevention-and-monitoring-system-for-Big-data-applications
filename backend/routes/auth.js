/**
 * Auth Routes — /api/auth
 * Handles user signup, login, and session verification via Supabase Auth.
 */
const express = require('express');
const router = express.Router();
const supabase = require('../config/db');
const { supabaseAdmin } = require('../config/db');

// POST /api/auth/signup — Register a new user
router.post('/signup', async (req, res) => {
    try {
        const { email, password, name } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                success: false,
                error: 'Email and password are required',
            });
        }

        // If we have an admin client, create user with auto-confirm
        if (supabaseAdmin) {
            // Use admin API to create a pre-confirmed user
            const { data: adminData, error: adminError } =
                await supabaseAdmin.auth.admin.createUser({
                    email,
                    password,
                    email_confirm: true,
                    user_metadata: { name: name || '' },
                });

            if (adminError) throw adminError;

            // Now sign them in to get a session
            const { data: loginData, error: loginError } =
                await supabase.auth.signInWithPassword({ email, password });

            if (loginError) throw loginError;

            return res.json({
                success: true,
                message: 'Account created and logged in successfully',
                user: loginData.user,
                session: loginData.session,
            });
        }

        // Fallback: standard signup (may require email confirmation)
        const { data, error } = await supabase.auth.signUp({
            email,
            password,
            options: {
                data: { name: name || '' },
            },
        });

        if (error) throw error;

        // If session is null, email confirmation is required
        if (!data.session) {
            return res.json({
                success: true,
                message: 'Account created! Please check your email to confirm, then log in.',
                user: data.user,
                session: null,
                requiresConfirmation: true,
            });
        }

        res.json({
            success: true,
            message: 'Account created successfully',
            user: data.user,
            session: data.session,
        });
    } catch (err) {
        res.status(400).json({ success: false, error: err.message });
    }
});

// POST /api/auth/login — Sign in an existing user
router.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                success: false,
                error: 'Email and password are required',
            });
        }

        const { data, error } = await supabase.auth.signInWithPassword({
            email,
            password,
        });

        if (error) throw error;

        res.json({
            success: true,
            message: 'Logged in successfully',
            user: data.user,
            session: data.session,
        });
    } catch (err) {
        res.status(401).json({ success: false, error: err.message });
    }
});

// GET /api/auth/me — Verify session / get current user
router.get('/me', async (req, res) => {
    try {
        const authHeader = req.headers.authorization;
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            return res.status(401).json({
                success: false,
                error: 'No token provided',
            });
        }

        const token = authHeader.split(' ')[1];
        const { data, error } = await supabase.auth.getUser(token);

        if (error) throw error;

        res.json({
            success: true,
            user: data.user,
        });
    } catch (err) {
        res.status(401).json({ success: false, error: err.message });
    }
});

// POST /api/auth/logout — Sign out (invalidate session server-side)
router.post('/logout', async (req, res) => {
    try {
        const { error } = await supabase.auth.signOut();
        if (error) throw error;
        res.json({ success: true, message: 'Logged out successfully' });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

module.exports = router;
