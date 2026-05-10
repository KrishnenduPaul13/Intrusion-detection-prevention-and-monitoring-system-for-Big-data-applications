const { createClient } = require('@supabase/supabase-js');
require('dotenv').config();

const SUPABASE_URL = process.env.SUPABASE_URL || '';
const SUPABASE_KEY = process.env.SUPABASE_KEY || '';
const SUPABASE_SERVICE_KEY = process.env.SUPABASE_SERVICE_KEY || '';

if (!SUPABASE_URL || !SUPABASE_KEY) {
    console.error('  ❌ Missing SUPABASE_URL or SUPABASE_KEY in .env');
    console.error('     Create a .env file in the backend/ directory with:');
    console.error('     SUPABASE_URL=https://your-project.supabase.co');
    console.error('     SUPABASE_KEY=your-anon-key');
    process.exit(1);
}

const supabase = createClient(SUPABASE_URL, SUPABASE_KEY);
console.log('  ✅ Supabase client initialized');

// Admin client for user management (auto-confirm signups)
let supabaseAdmin = null;
if (SUPABASE_SERVICE_KEY) {
    supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SERVICE_KEY, {
        auth: { autoRefreshToken: false, persistSession: false },
    });
    console.log('  ✅ Supabase admin client initialized (auto-confirm enabled)');
} else {
    console.log('  ⚠️  No SUPABASE_SERVICE_KEY — email confirmation required for signup');
}

module.exports = supabase;
module.exports.supabaseAdmin = supabaseAdmin;
