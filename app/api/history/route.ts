import { NextRequest, NextResponse } from 'next/server';
import { OctaStore } from '@/lib/database/store';
import { getAuthenticatedUser } from '@/lib/security/auth-helper';

export async function GET(req: NextRequest) {
  const user = getAuthenticatedUser(req);
  const { searchParams } = new URL(req.url);
  const scanType = searchParams.get('scanType')?.toLowerCase() || 'all';
  const verdict = searchParams.get('verdict')?.toUpperCase() || 'ALL';
  const search = searchParams.get('search')?.toLowerCase().trim() || '';

  let records = OctaStore.getUserScans(user?.id);

  if (scanType && scanType !== 'all') {
    records = records.filter((r) => r.scanType === scanType);
  }
  if (verdict && verdict !== 'ALL') {
    records = records.filter((r) => r.verdict === verdict || r.severity === verdict);
  }
  if (search) {
    records = records.filter(
      (r) =>
        r.target.toLowerCase().includes(search) ||
        r.scanId.toLowerCase().includes(search) ||
        r.summary.toLowerCase().includes(search)
    );
  }

  return NextResponse.json({
    success: true,
    total: records.length,
    scans: records,
  });
}

export async function DELETE(req: NextRequest) {
  const user = getAuthenticatedUser(req);
  const { searchParams } = new URL(req.url);
  const scanId = searchParams.get('scanId')?.trim() || '';

  if (!scanId) {
    return NextResponse.json(
      { success: false, error: 'scanId query parameter is required.' },
      { status: 400 }
    );
  }

  const deleted = OctaStore.deleteScan(
    scanId,
    user?.id || null,
    user?.role === 'admin'
  );

  if (!deleted) {
    return NextResponse.json(
      { success: false, error: 'Scan record not found or permission denied.' },
      { status: 404 }
    );
  }

  return NextResponse.json({
    success: true,
    message: `Scan record ${scanId} deleted.`,
  });
}
