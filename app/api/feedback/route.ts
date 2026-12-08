import { NextRequest, NextResponse } from 'next/server';
import { OctaStore } from '@/lib/database/store';
import { getAuthenticatedUser } from '@/lib/security/auth-helper';

export async function GET() {
  const reviews = OctaStore.getVisibleReviews();
  const summary = OctaStore.getFeedbackSummary();

  return NextResponse.json({
    success: true,
    summary,
    reviews,
  });
}

export async function POST(req: NextRequest) {
  try {
    const user = getAuthenticatedUser(req);
    const body = (await req.json()) as {
      userName?: string;
      userEmail?: string;
      overallRating?: number;
      easeOfUseRating?: number;
      accuracyRating?: number;
      category?: string;
      writtenReview?: string;
      improvementSuggestions?: string;
    };

    const userName = (body.userName || user?.fullName || '').trim();
    const userEmail = (body.userEmail || user?.email || '').trim().toLowerCase();
    const writtenReview = (body.writtenReview || '').trim();
    const category = (body.category || 'Fraud Detection Accuracy').trim();
    const overallRating = Number(body.overallRating || 5);
    const easeOfUseRating = Number(body.easeOfUseRating || 5);
    const accuracyRating = Number(body.accuracyRating || 5);

    if (userName.length < 2) {
      return NextResponse.json(
        { success: false, error: 'Please provide your name (at least 2 characters).' },
        { status: 400 }
      );
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(userEmail)) {
      return NextResponse.json(
        { success: false, error: 'Please provide a valid email address.' },
        { status: 400 }
      );
    }
    if (writtenReview.length < 10) {
      return NextResponse.json(
        {
          success: false,
          error: 'Please write a review of at least 10 characters.',
        },
        { status: 400 }
      );
    }

    const created = OctaStore.addReview({
      userId: user?.id || null,
      userName,
      userEmail,
      overallRating,
      easeOfUseRating,
      accuracyRating,
      category,
      writtenReview,
      improvementSuggestions: body.improvementSuggestions,
    });

    return NextResponse.json({
      success: true,
      message: 'Thank you! Your review has been published.',
      review: {
        ...created,
        userEmail: undefined,
      },
      summary: OctaStore.getFeedbackSummary(),
    });
  } catch (err) {
    return NextResponse.json(
      {
        success: false,
        error: err instanceof Error ? err.message : 'Failed to submit feedback.',
      },
      { status: 400 }
    );
  }
}
