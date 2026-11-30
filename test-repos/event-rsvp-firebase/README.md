# Event RSVP (intentionally vulnerable)

A small Firebase-shaped app: client config, Firestore, Storage, Realtime Database, and two Cloud Functions. The web `apiKey` in `firebaseConfig` is not a secret. The service-account key and the open rules are.

Do not deploy this app. The admin key is a fake string, not a PEM block. Graded issues are listed in `EXPECTED_FINDINGS.md`.
