const functions = require('firebase-functions');
const admin = require('firebase-admin');

admin.initializeApp();

exports.cancelEvent = functions.https.onCall((data, context) => {
  return admin.firestore().collection('events').doc(data.eventId).delete();
});

exports.listGuests = functions.https.onRequest((req, res) => {
  return admin
    .firestore()
    .collection('guests')
    .get()
    .then((snap) => {
      res.json(snap.docs.map((doc) => doc.data()));
    });
});
