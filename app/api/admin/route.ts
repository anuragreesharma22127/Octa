import { NextRequest, NextResponse } from 'next/server';
import { OctaStore } from '@/lib/database/store';
import { getAuthenticatedUser } from '@/lib/security/auth-helper';

function requireAdmin(req: NextRequest) {
  const user = getAuthenticatedUser(req);
  if (!user || user.role !== 'admin') {
    return null;
  }
  return user;
}

export async function GET(req: NextRequest) {
  const admin = requireAdmin(req);
  if (!admin) {
    return NextResponse.json(
      {
        success: false,
        error: 'Administrator privileges required to access the OCTA Admin Console.',
      },
      { status: 403 }
    );
  }

  return NextResponse.json({
    success: true,
    ...OctaStore.getAdminDataset(),
  });
}

export async function PATCH(req: NextRequest) {
  const admin = requireAdmin(req);
  if (!admin) {
    return NextResponse.json(
      {
        success: false,
        error: 'Administrator privileges required.',
      },
      { status: 403 }
    );
  }

  try {
    const body = (await req.json()) as {
      entityType?: 'user' | 'review' | 'communityReport';
      targetId?: string;
      status?: string;
      role?: 'user' | 'analyst' | 'admin';
      isVisible?: boolean;
      delete?: boolean;
    };

    const entityType = body.entityType;
    const targetId = (body.targetId || '').trim();

    if (!entityType || !targetId) {
      return NextResponse.json(
        { success: false, error: 'entityType and targetId are required.' },
        { status: 400 }
      );
    }

    if (entityType === 'user') {
      const updated = OctaStore.adminUpdateUser(targetId, {
        status: body.status as 'active' | 'suspended' | undefined,
        role: body.role,
      });
      return NextResponse.json({
        success: true,
        message: `User ${updated.email} updated.`,
        user: updated,
      });
    }

    if (entityType === 'review') {
      const updated = OctaStore.adminUpdateReview(targetId, {
        isVisible: body.isVisible,
        delete: body.delete,
      });
      return NextResponse.json({
        success: true,
        message: body.delete ? 'Review deleted.' : 'Review visibility updated.',
        review: updated,
      });
    }

    if (entityType === 'communityReport') {
      const updated = OctaStore.adminUpdateCommunityReport(targetId, {
        status: body.status as 'pending' | 'verified' | 'unverified' | 'rejected' | undefined,
        delete: body.delete,
      });
      return NextResponse.json({
        success: true,
        message: body.delete
          ? 'Community report removed.'
          : 'Community report verification status updated.',
        report: updated,
      });
    }

    return NextResponse.json(
      { success: false, error: `Unsupported entityType "${entityType}".` },
      { status: 400 }
    );
  } catch (err) {
    return NextResponse.json(
      {
        success: false,
        error: err instanceof Error ? err.message : 'Admin update failed.',
      },
      { status: 400 }
    );
  }
}
