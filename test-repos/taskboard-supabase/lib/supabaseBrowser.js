import { createClient } from '@supabase/supabase-js';

// Public client. Safe only when every table has row-level security.
const supabaseUrl = 'https://demo-project.supabase.co';
const supabaseAnonKey = 'FAKE_SUPABASE_ANON_KEY_taskboard_demo_only_0001';

export const supabase = createClient(supabaseUrl, supabaseAnonKey);
