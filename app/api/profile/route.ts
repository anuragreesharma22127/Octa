import { NextRequest, NextResponse } from 'next/server';
import { OctaStore } from '@/lib/database/store';
import { getAuthenticatedUser } from '@/lib/security/auth-helper';

export async function GET(req: NextRequest) {
  const user = getAuthenticatedUser(req);
  if (!user) {
    return NextResponse.json(
      { success: false, error: 'Authentication required to view profile.' },
      { status: 401 }
    );
  }

  const userScans = OctaStore.getUserScans(user.id).filter((s) => s.userId === user.id);
  const threatsDetected = userScans.filter(
    (s) =>
      s.verdict === 'CRITICAL' ||
      s.verdict === 'HIGH RISK' ||
      s.verdict === 'SUSPICIOUS'
  ).length;

  return NextResponse.json({
    success: true,
    profile: user,
    stats: {
      totalScans: userScans.length,
      threatsDetected,
      safeScans: userScans.filter(
        (s) => s.verdict === 'SAFE / NO KNOWN THREAT DETECTED' || s.verdict === 'LOW RISK'
      ).length,
    },
    recentActivity: userScans.slice(0, 10),
  });
}

export async function PATCH(req: NextRequest) {
  const user = getAuthenticatedUser(req);
  if (!user) {
    return NextResponse.json(
      { success: false, error: 'Authentication required to update profile.' },
      { status: 401 }
    );
  }

  try {
    const body = (await req.json()) as {
      fullName?: string;
      avatarUrl?: string;
      currentPassword?: string;
      newPassword?: string;
    };

    const updated = OctaStore.updateUserProfile(user.id, body);
    return NextResponse.json({
      success: true,
      message: 'Profile updated successfully.',
      profile: updated,
    });
  } catch (err) {
    return NextResponse.json(
      {
        success: false,
        error: err instanceof Error ? err.message : 'Failed to update profile.',
      },
      { status: 400 }
    );
  }
}
