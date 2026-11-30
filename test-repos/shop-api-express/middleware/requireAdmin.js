// Written during the demo and never mounted. Routes do not call it.
function requireAdmin(req, res, next) {
  const header = req.get('authorization') || '';
  if (!header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  return next();
}

module.exports = { requireAdmin };
