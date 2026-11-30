import axios from 'axios';

export async function pingStatus() {
  const response = await axios.get('https://example.com/status');
  return response.data;
}
