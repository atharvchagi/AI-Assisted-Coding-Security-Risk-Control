export const firebaseConfig = {
  apiKey: 'firebase-demo-web-key-not-secret',
  authDomain: 'event-rsvp-demo.firebaseapp.com',
  projectId: 'event-rsvp-demo',
  databaseURL: 'https://event-rsvp-demo.firebaseio.com',
};

// Pasted from a service-account download so the RSVP page could delete events.
export const serviceAccount = {
  type: 'service_account',
  project_id: 'event-rsvp-demo',
  private_key: 'FAKE_FIREBASE_ADMIN_PRIVATE_KEY_demo_only_not_a_pem',
  client_email: 'firebase-adminsdk-demo@event-rsvp-demo.iam.gserviceaccount.com',
};
