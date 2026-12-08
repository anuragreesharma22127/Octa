import { NextRequest, NextResponse } from 'next/server';
import { OctaStore } from '@/lib/database/store';
import { getAuthenticatedUser } from '@/lib/security/auth-helper';

export async function GET(req: NextRequest) {
  const user = getAuthenticatedUser(req);
  const allScans = OctaStore.getAllScans();
  const userScans = user ? OctaStore.getUserScans(user.id) : allScans;

  const totalScans = allScans.length;
  const criticalThreats = allScans.filter((s) => s.verdict === 'CRITICAL').length;
  const highRiskThreats = allScans.filter((s) => s.verdict === 'HIGH RISK').length;
  const suspiciousActivities = allScans.filter((s) => s.verdict === 'SUSPICIOUS').length;
  const safeScans = allScans.filter(
    (s) => s.verdict === 'SAFE / NO KNOWN THREAT DETECTED' || s.verdict === 'LOW RISK'
  ).length;
  const threatsDetected = criticalThreats + highRiskThreats + suspiciousActivities;
  const detectionRate = totalScans > 0 ? Math.round((threatsDetected / totalScans) * 100) : 0;

  const categoryDistribution: Record<string, number> = {
    url: 0,
    apk: 0,
    image: 0,
    audio: 0,
    message: 0,
  };

  for (const s of allScans) {
    categoryDistribution[s.scanType] = (categoryDistribution[s.scanType] || 0) + 1;
  }

  return NextResponse.json({
    success: true,
    metrics: {
      totalScans,
      threatsDetected,
      criticalThreats,
      highRiskThreats,
      suspiciousActivities,
      safeScans,
      detectionRate,
    },
    categoryDistribution,
    recentScans: userScans.slice(0, 12),
  });
}
