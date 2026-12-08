import { ScanFinding, isPrivateOrReservedHost } from '@/lib/octa-core';

export interface ThreatIntelResult {
  findings: ScanFinding[];
  sourcesQueried: string[];
  providerDetails: Record<string, unknown>;
}

/**
 * Centralized Server-Side External Threat Intelligence Layer.
 * Queries:
 * 1. Google Safe Browsing API v4 (when GOOGLE_SAFE_BROWSING_API_KEY is configured)
 * 2. VirusTotal API v3 (when VIRUSTOTAL_API_KEY is configured)
 * 3. URLhaus API (abuse.ch)
 * 4. Safe Passive HTTP/TLS Header & Redirect Inspector (with SSRF protection)
 */
export async function queryUrlThreatIntelligence(
  normalizedUrl: string,
  hostname: string
): Promise<ThreatIntelResult> {
  const findings: ScanFinding[] = [];
  const sourcesQueried: string[] = ['Static URL Heuristic Engine'];
  const providerDetails: Record<string, unknown> = {};

  if (!isPrivateOrReservedHost(hostname)) {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 3000);
      const res = await fetch(normalizedUrl, {
        method: 'HEAD',
        redirect: 'manual',
        signal: controller.signal,
        headers: { 'User-Agent': 'OCTA-Security-Scanner/2.5' },
      });
      clearTimeout(timeout);
      sourcesQueried.push('Live HTTP/TLS Transport Probe');

      const location = res.headers.get('location');
      providerDetails.httpProbe = {
        status: res.status,
        redirectLocation: location || null,
        serverHeader: res.headers.get('server') || null,
        strictTransportSecurity: Boolean(res.headers.get('strict-transport-security')),
      };

      if (res.status >= 300 && res.status < 400 && location) {
        try {
          const redirectUrl = new URL(location, normalizedUrl);
          if (redirectUrl.hostname.toLowerCase() !== hostname) {
            findings.push({
              title: 'Cross-Domain HTTP Redirect Detected',
              description: `Target URL issues an HTTP ${res.status} redirect to an external host (${redirectUrl.hostname}).`,
              severity: 'MEDIUM',
              source: 'Live HTTP/TLS Transport Probe',
            });
          }
        } catch {
          // Ignore malformed relative URL
        }
      }
    } catch (err) {
      providerDetails.httpProbe = {
        status: 'unreachable_or_timed_out',
        note: err instanceof Error ? err.message : 'Network unreachable',
      };
    }
  } else {
    providerDetails.httpProbe = {
      status: 'skipped_private_host_ssrf_protection',
    };
  }

  const gsbKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
  if (gsbKey) {
    try {
      const gsbRes = await fetch(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(gsbKey)}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            client: { clientId: 'octa-fraud-intel', clientVersion: '2.5.0' },
            threatInfo: {
              threatTypes: [
                'MALWARE',
                'SOCIAL_ENGINEERING',
                'UNWANTED_SOFTWARE',
                'POTENTIALLY_HARMFUL_APPLICATION',
              ],
              platformTypes: ['ANY_PLATFORM'],
              threatEntryTypes: ['URL'],
              threatEntries: [{ url: normalizedUrl }],
            },
          }),
        }
      );

      if (gsbRes.ok) {
        const gsbData = (await gsbRes.json()) as { matches?: Array<{ threatType: string }> };
        sourcesQueried.push('Google Safe Browsing v4');
        const matches = gsbData.matches || [];
        providerDetails.googleSafeBrowsing = {
          status: 'connected',
          matchesCount: matches.length,
          threatTypes: matches.map((m) => m.threatType),
        };
        if (matches.length > 0) {
          findings.push({
            title: `Google Safe Browsing Blacklist Match (${matches.map((m) => m.threatType).join(', ')})`,
            description:
              'Verified threat intelligence hit: Google Safe Browsing flagged this URL for active social engineering or malware distribution.',
            severity: 'CRITICAL',
            source: 'Google Safe Browsing v4 (Verified External Intel)',
          });
        }
      } else {
        providerDetails.googleSafeBrowsing = { status: `http_${gsbRes.status}` };
      }
    } catch (err) {
      providerDetails.googleSafeBrowsing = {
        status: 'error',
        message: err instanceof Error ? err.message : 'Request failed',
      };
    }
  } else {
    providerDetails.googleSafeBrowsing = {
      status: 'awaiting_api_key',
      envVar: 'GOOGLE_SAFE_BROWSING_API_KEY',
    };
  }

  const vtKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (vtKey) {
    try {
      const urlId = Buffer.from(normalizedUrl).toString('base64url');
      const vtRes = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
        headers: { 'x-apikey': vtKey },
      });
      if (vtRes.ok) {
        const vtData = (await vtRes.json()) as {
          data?: {
            attributes?: {
              last_analysis_stats?: {
                malicious?: number;
                suspicious?: number;
                harmless?: number;
              };
            };
          };
        };
        sourcesQueried.push('VirusTotal v3');
        const stats = vtData.data?.attributes?.last_analysis_stats || {};
        const malicious = stats.malicious || 0;
        const suspicious = stats.suspicious || 0;
        providerDetails.virusTotal = {
          status: 'connected',
          malicious,
          suspicious,
          harmless: stats.harmless || 0,
        };
        if (malicious > 0 || suspicious > 0) {
          findings.push({
            title: `VirusTotal Multi-Engine Detection (${malicious} Malicious, ${suspicious} Suspicious)`,
            description: `VirusTotal threat engines reported ${malicious} malicious and ${suspicious} suspicious detections for this URL.`,
            severity: malicious >= 2 ? 'CRITICAL' : 'HIGH',
            source: 'VirusTotal v3 (Verified External Intel)',
          });
        }
      } else {
        providerDetails.virusTotal = { status: `http_${vtRes.status}` };
      }
    } catch (err) {
      providerDetails.virusTotal = {
        status: 'error',
        message: err instanceof Error ? err.message : 'Request failed',
      };
    }
  } else {
    providerDetails.virusTotal = {
      status: 'awaiting_api_key',
      envVar: 'VIRUSTOTAL_API_KEY',
    };
  }

  const urlhausKey = process.env.URLHAUS_API_KEY?.trim();
  if (urlhausKey) {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 3000);
      const uhRes = await fetch('https://urlhaus-api.abuse.ch/v1/host/', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'Auth-Key': urlhausKey,
        },
        body: `host=${encodeURIComponent(hostname)}`,
        signal: controller.signal,
      });
      clearTimeout(timeout);

      if (uhRes.ok) {
        const uhData = (await uhRes.json()) as {
          query_status?: string;
          url_count?: string | number;
        };
        sourcesQueried.push('URLhaus (abuse.ch)');
        providerDetails.urlhaus = {
          status: 'connected',
          queryStatus: uhData.query_status || 'no_results',
          urlCount: Number(uhData.url_count || 0),
        };
        if (uhData.query_status === 'ok' && Number(uhData.url_count || 0) > 0) {
          findings.push({
            title: `URLhaus Malware Distribution Host Match (${uhData.url_count} URLs)`,
            description: `Verified threat intelligence: Host "${hostname}" is listed in the abuse.ch URLhaus malware feed.`,
            severity: 'CRITICAL',
            source: 'URLhaus (Verified External Intel)',
          });
        }
      } else {
        providerDetails.urlhaus = { status: `http_${uhRes.status}` };
      }
    } catch {
      providerDetails.urlhaus = {
        status: 'unavailable',
        envVar: 'URLHAUS_API_KEY',
      };
    }
  } else {
    providerDetails.urlhaus = {
      status: 'awaiting_api_key',
      envVar: 'URLHAUS_API_KEY',
    };
  }

  return { findings, sourcesQueried, providerDetails };
}

export async function queryApkHashIntelligence(sha256: string): Promise<ThreatIntelResult> {
  const findings: ScanFinding[] = [];
  const sourcesQueried: string[] = ['Static APK Manifest & Binary Inspector'];
  const providerDetails: Record<string, unknown> = {};

  const vtKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (vtKey && /^[a-f0-9]{64}$/i.test(sha256)) {
    try {
      const vtRes = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
        headers: { 'x-apikey': vtKey },
      });
      if (vtRes.ok) {
        const vtData = (await vtRes.json()) as {
          data?: {
            attributes?: {
              last_analysis_stats?: {
                malicious?: number;
                suspicious?: number;
              };
            };
          };
        };
        sourcesQueried.push('VirusTotal v3 File Hash Lookup');
        const stats = vtData.data?.attributes?.last_analysis_stats || {};
        const malicious = stats.malicious || 0;
        const suspicious = stats.suspicious || 0;
        providerDetails.virusTotal = { status: 'connected', malicious, suspicious };
        if (malicious > 0 || suspicious > 0) {
          findings.push({
            title: `VirusTotal Known Malware Hash Match (${malicious} Detections)`,
            description: `SHA-256 hash matched a known malicious Android package in VirusTotal (${malicious} antivirus engines flagged this binary).`,
            severity: 'CRITICAL',
            source: 'VirusTotal v3 (Verified External Intel)',
          });
        }
      } else {
        providerDetails.virusTotal = {
          status: vtRes.status === 404 ? 'hash_not_in_vt_corpus' : `http_${vtRes.status}`,
        };
      }
    } catch (err) {
      providerDetails.virusTotal = {
        status: 'error',
        message: err instanceof Error ? err.message : 'Request failed',
      };
    }
  } else {
    providerDetails.virusTotal = {
      status: 'awaiting_api_key',
      envVar: 'VIRUSTOTAL_API_KEY',
    };
  }

  return { findings, sourcesQueried, providerDetails };
}
