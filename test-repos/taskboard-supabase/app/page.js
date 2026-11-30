import { AdminPanel } from '../components/AdminPanel';
import { TaskList } from '../components/TaskList';

export default function Home() {
  return (
    <main>
      <h1>Taskboard</h1>
      <TaskList />
      <AdminPanel />
    </main>
  );
}
