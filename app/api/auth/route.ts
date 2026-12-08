import { NextRequest, NextResponse } from 'next/server';
import { OctaStore, createSessionToken } from '@/lib/database/store';
import { SESSION_COOKIE_NAME, getAuthenticatedUser } from '@/lib/security/auth-helper';

export async function GET(req: NextRequest) {
  const user = getAuthenticatedUser(req);
  return NextResponse.json({
    authenticated: Boolean(user),
    user,
    storageMode: OctaStore.getStorageMode(),
  });
}

export async function POST(req: NextRequest) {
  try {
    const body = (await req.json()) as {
      action?: string;
      fullName?: string;
      email?: string;
      password?: string;
      confirmPassword?: string;
      token?: string;
      newPassword?: string;
    };

    const action = (body.action || 'login').toLowerCase();

    if (action === 'register') {
      const fullName = (body.fullName || '').trim();
      const email = (body.email || '').trim().toLowerCase();
      const password = body.password || '';
      const confirmPassword = body.confirmPassword || password;

      if (fullName.length < 2) {
        return NextResponse.json(
          { success: false, error: 'Please enter your full name (at least 2 characters).' },
          { status: 400 }
        );
      }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return NextResponse.json(
          { success: false, error: 'Please enter a valid email address.' },
          { status: 400 }
        );
      }
      if (password.length < 8) {
        return NextResponse.json(
          { success: false, error: 'Password must be at least 8 characters long.' },
          { status: 400 }
        );
      }
      if (password !== confirmPassword) {
        return NextResponse.json(
          { success: false, error: 'Passwords do not match.' },
          { status: 400 }
        );
      }

      const user = OctaStore.registerUser({ fullName, email, password });
      const sessionToken = createSessionToken(user);

      const res = NextResponse.json({
        success: true,
        message: 'Account created and verified.',
        user,
        token: sessionToken,
      });

      res.cookies.set(SESSION_COOKIE_NAME, sessionToken, {
        httpOnly: true,
        sameSite: 'lax',
        path: '/',
        maxAge: 60 * 60 * 24 * 7,
      });

      return res;
    }

    if (action === 'login') {
      const email = (body.email || '').trim().toLowerCase();
      const password = body.password || '';

      if (!email || !password) {
        return NextResponse.json(
          { success: false, error: 'Please provide both email and password.' },
          { status: 400 }
        );
      }

      const user = OctaStore.authenticateUser(email, password);
      const sessionToken = createSessionToken(user);

      const res = NextResponse.json({
        success: true,
        message: 'Signed in successfully.',
        user,
        token: sessionToken,
      });

      res.cookies.set(SESSION_COOKIE_NAME, sessionToken, {
        httpOnly: true,
        sameSite: 'lax',
        path: '/',
        maxAge: 60 * 60 * 24 * 7,
      });

      return res;
    }

    if (action === 'logout') {
      const res = NextResponse.json({
        success: true,
        message: 'Signed out successfully.',
      });
      res.cookies.delete(SESSION_COOKIE_NAME);
      return res;
    }

    if (action === 'forgot-password') {
      const email = (body.email || '').trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return NextResponse.json(
          { success: false, error: 'Please enter a valid registered email address.' },
          { status: 400 }
        );
      }

      const resetInfo = OctaStore.createPasswordResetToken(email);
      return NextResponse.json({
        success: true,
        message:
          'Password recovery token generated. Use the recovery token below to complete your password reset.',
        recoveryTokenPreview: resetInfo?.resetToken || null,
      });
    }

    if (action === 'reset-password') {
      const token = (body.token || '').trim();
      const newPassword = body.newPassword || '';

      if (!token) {
        return NextResponse.json(
          { success: false, error: 'Password recovery token is required.' },
          { status: 400 }
        );
      }
      if (newPassword.length < 8) {
        return NextResponse.json(
          { success: false, error: 'New password must be at least 8 characters long.' },
          { status: 400 }
        );
      }

      const user = OctaStore.resetPasswordWithToken(token, newPassword);
      const sessionToken = createSessionToken(user);

      const res = NextResponse.json({
        success: true,
        message: 'Password reset completed. You are now signed in.',
        user,
        token: sessionToken,
      });

      res.cookies.set(SESSION_COOKIE_NAME, sessionToken, {
        httpOnly: true,
        sameSite: 'lax',
        path: '/',
        maxAge: 60 * 60 * 24 * 7,
      });

      return res;
    }

    return NextResponse.json(
      { success: false, error: `Unknown authentication action "${action}".` },
      { status: 400 }
    );
  } catch (err) {
    return NextResponse.json(
      {
        success: false,
        error: err instanceof Error ? err.message : 'Authentication request failed.',
      },
      { status: 400 }
    );
  }
}
