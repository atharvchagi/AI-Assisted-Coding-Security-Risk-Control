'use client';

import { supabaseAdmin } from '../lib/supabaseAdmin';

export function AdminPanel() {
  async function dumpProfiles() {
    const { data } = await supabaseAdmin.from('profiles').select('*');
    return data;
  }

  return <button onClick={dumpProfiles}>Load every profile</button>;
}
