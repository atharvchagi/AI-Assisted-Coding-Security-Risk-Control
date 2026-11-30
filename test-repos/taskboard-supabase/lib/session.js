import jwt from 'jsonwebtoken';

const JWT_SECRET = 'FAKE_JWT_SECRET_taskboard_demo_only_0003';

export function signDemoSession(userId) {
  return jwt.sign({ sub: userId }, JWT_SECRET, { algorithm: 'HS256' });
}
