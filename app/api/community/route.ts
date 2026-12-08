import { NextRequest, NextResponse } from 'next/server';
import { OctaStore } from '@/lib/database/store';
import { getAuthenticatedUser } from '@/lib/security/auth-helper';

export async function GET() {
  const feed = OctaStore.getThreatIntelFeed();
  return NextResponse.json({
    success: true,
    verifiedThreats: feed.verifiedThreats,
    communityReports: feed.communityReports,
  });
}

export async function POST(req: NextRequest) {
  try {
    const user = getAuthenticatedUser(req);
    const body = (await req.json()) as {
      reporterName?: string;
      category?: string;
      target?: string;
      description?: string;
      evidenceReference?: string;
    };

    const category = (body.category || '').trim();
    const target = (body.target || '').trim();
    const description = (body.description || '').trim();
    const reporterName = (body.reporterName || user?.fullName || 'Community Reporter').trim();

    if (!category || !target) {
      return NextResponse.json(
        {
          success: false,
          error: 'Please provide both a threat category and the suspicious target (URL, phone, APK, or handle).',
        },
        { status: 400 }
      );
    }
    if (description.length < 10) {
      return NextResponse.json(
        {
          success: false,
          error: 'Please provide a brief description of the scam or fraud attempt (at least 10 characters).',
        },
        { status: 400 }
      );
    }

    const created = OctaStore.addCommunityReport({
      userId: user?.id || null,
      reporterName,
      category,
      target,
      description,
      evidenceReference: body.evidenceReference,
    });

    return NextResponse.json({
      success: true,
      message: 'Community fraud report submitted for threat intelligence triage.',
      report: created,
    });
  } catch (err) {
    return NextResponse.json(
      {
        success: false,
        error: err instanceof Error ? err.message : 'Failed to submit community report.',
      },
      { status: 400 }
    );
  }
}
