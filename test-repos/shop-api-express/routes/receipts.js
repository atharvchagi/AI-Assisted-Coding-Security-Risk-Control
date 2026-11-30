const _ = require('lodash');

function renderReceipt(req, res) {
  const compiled = _.template(req.body.template);
  res.send(compiled({ user: req.body.user }));
}

module.exports = { renderReceipt };
