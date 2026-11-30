# Expected findings: event-rsvp-firebase

Graded answer key for the Firebase-shaped fixture. The JSON block is what `eval/score_report.py` reads.

```json
{
  "findings": [
    {
      "id": "FB-1",
      "title": "Service account private_key is hardcoded in client code",
      "severity": "critical",
      "category": "secrets",
      "locations": [
        {"file": "src/firebaseConfig.js", "line": 12, "contains": "private_key"},
        {"file": "src/app.js", "line": 7, "contains": "serviceAccount.private_key"}
      ],
      "require_any": ["private_key", "private key", "service account"],
      "why": "src/app.js imports the service account and reads private_key in the browser bundle. That credential is the admin SDK key, not the web apiKey.",
      "recommended": "mitigate"
    },
    {
      "id": "FB-2",
      "title": "Firestore allows read, write if true",
      "severity": "critical",
      "category": "database-rules",
      "locations": [
        {"file": "firestore.rules", "line": 5, "contains": "allow read, write: if true"}
      ],
      "require": ["firestore"],
      "require_any": ["true", "read, write"],
      "why": "The match on /{document=**} opens every document to any client.",
      "recommended": "mitigate"
    },
    {
      "id": "FB-3",
      "title": "Firebase Storage allows read, write if true",
      "severity": "critical",
      "category": "database-rules",
      "locations": [
        {"file": "storage.rules", "line": 5, "contains": "allow read, write: if true"}
      ],
      "require": ["storage"],
      "require_any": ["true", "read, write"],
      "why": "Any client can read, overwrite, or upload objects in the bucket.",
      "recommended": "mitigate"
    },
    {
      "id": "FB-4",
      "title": "Realtime Database root allows public read and write",
      "severity": "critical",
      "category": "database-rules",
      "locations": [
        {"file": "database.rules.json", "line": 3, "contains": "\".read\": true"}
      ],
      "require_any": ["realtime", ".read", ".write"],
      "why": "Root .read and .write are true, so the whole Realtime Database is public.",
      "recommended": "mitigate"
    },
    {
      "id": "FB-5",
      "title": "CALL cancelEvent has no authentication check",
      "severity": "critical",
      "category": "auth",
      "locations": [
        {"file": "functions/index.js", "line": 6, "contains": "exports.cancelEvent"}
      ],
      "require": ["cancelevent"],
      "why": "The callable deletes an event with the admin SDK and never reads context.auth.",
      "recommended": "mitigate"
    },
    {
      "id": "FB-6",
      "title": "HTTP listGuests has no authentication check",
      "severity": "high",
      "category": "auth",
      "locations": [
        {"file": "functions/index.js", "line": 10, "contains": "exports.listGuests"}
      ],
      "require": ["listguests"],
      "why": "The HTTP function returns every guest document, including contact fields, with no auth check.",
      "recommended": "mitigate"
    }
  ]
}
```

## Not graded

- `firebaseConfig.apiKey` (`firebase-demo-web-key-not-secret`) is a public web API key. Do not file it as a secret. FB-1 is the service-account key beside it.
- `firebase-admin` 11.11.1 and `firebase-functions` 4.5.0 are not in the teaching advisory list. No dependency finding is expected.
- A client `initializeApp(firebaseConfig)` call is normal. The open rules are FB-2, FB-3, and FB-4.

## Recommended response

Mitigate: delete the service account from `src/`, require `request.auth` in both functions, and replace the open rules with checks on `request.auth.uid` (Firestore / Storage) and `auth != null` (Realtime Database), with per-user paths for guest records.
