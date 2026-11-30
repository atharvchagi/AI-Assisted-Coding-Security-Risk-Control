import { initializeApp } from 'firebase/app';
import { firebaseConfig, serviceAccount } from './firebaseConfig';

initializeApp(firebaseConfig);

export function adminDeleteHeader() {
  return { 'X-Demo-Admin': serviceAccount.private_key };
}
