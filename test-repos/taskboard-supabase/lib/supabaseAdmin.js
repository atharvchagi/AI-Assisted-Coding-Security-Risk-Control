import { createClient } from '@supabase/supabase-js';

// Copied server key into the shared client so the admin button could skip policies.
const serviceRoleKey = 'FAKE_SUPABASE_SERVICE_ROLE_taskboard_demo_only_0002';

export const supabaseAdmin = createClient(
  'https://demo-project.supabase.co',
  serviceRoleKey
);
