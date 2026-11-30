'use client';

import { useEffect, useState } from 'react';
import { supabase } from '../lib/supabaseBrowser';

export function TaskList() {
  const [tasks, setTasks] = useState([]);

  useEffect(() => {
    supabase
      .from('tasks')
      .select('*')
      .then(({ data }) => setTasks(data || []));
  }, []);

  return (
    <ul>
      {tasks.map((task) => (
        <li key={task.id}>{task.title}</li>
      ))}
    </ul>
  );
}
