import { supabaseAdmin } from '../../../lib/supabaseAdmin';

export async function POST(request) {
  const body = await request.json();
  const origin = request.headers.get('origin') ?? '*';
  const { data, error } = await supabaseAdmin.from('tasks').insert(body);
  return Response.json(
    { data, error },
    {
      headers: {
        'Access-Control-Allow-Origin': origin,
        'Access-Control-Allow-Credentials': 'true',
      },
    }
  );
}

export async function DELETE(request) {
  const { id } = await request.json();
  const { error } = await supabaseAdmin.from('tasks').delete().eq('id', id);
  return Response.json({ error });
}
