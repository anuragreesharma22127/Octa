import { NextRequest } from 'next/server';
import {
  OctaStore,
  PublicUserProfile,
  toPublicProfile,
  verifySessionToken,
} from '@/lib/database/store';

export const SESSION_COOKIE_NAME = 'octa_session_token';

export function getAuthenticatedUser(req: NextRequest): PublicUserProfile | null {
  const cookieToken = req.cookies.get(SESSION_COOKIE_NAME)?.value;
  const authHeader = req.headers.get('authorization');
  const bearerToken = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;

  const token = bearerToken || cookieToken;
  const claims = verifySessionToken(token);
  if (!claims) return null;

  const record = OctaStore.findUserById(claims.sub);
  if (!record || record.status === 'suspended') return null;

  return toPublicProfile(record);
}
