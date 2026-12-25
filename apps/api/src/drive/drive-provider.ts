import { Injectable, Logger } from '@nestjs/common';
import { redactOAuthSecrets } from './drive-crypto.util';

export const ALLOWED_SIGN_IN_SCOPES = ['openid', 'email', 'profile'] as const;
export const ALLOWED_DRIVE_SCOPES = [
  'https://www.googleapis.com/auth/drive.file',
  'https://www.googleapis.com/auth/drive.appdata',
] as const;

export interface OAuthTokenResponse {
  accessToken: string;
  refreshToken?: string;
  expiresIn: number;
  scope: string;
  idToken?: string;
}

export interface GoogleUserInfo {
  sub: string;
  email: string;
  emailVerified: boolean;
}

export interface ResumableInitResult {
  sessionUri: string;
  driveFileId?: string;
}

export interface DriveFileMetadata {
  id: string;
  name: string;
  mimeType: string;
  sizeBytes: number;
  appProperties?: Record<string, string>;
}

export class DriveProviderError extends Error {
  constructor(
    message: string,
    public readonly statusCode: number,
    public readonly code: 'AUTH_EXPIRED' | 'AUTH_REVOKED' | 'QUOTA_EXHAUSTED' | 'UNAVAILABLE' | 'BAD_REQUEST' | 'NOT_FOUND',
  ) {
    super(redactOAuthSecrets(message));
  }
}

/**
 * Portable Google Drive v3 + OAuth2 HTTP Provider.
 * Defaults strictly to official HTTPS Google endpoints.
 * Endpoint overrides are permitted ONLY in non-production environments for automated integration tests.
 */
@Injectable()
export class GoogleDriveProvider {
  private readonly logger = new Logger(GoogleDriveProvider.name);

  private get oauthAuthUrl(): string {
    return this.resolveUrl(process.env.GOOGLE_OAUTH_AUTH_URL, 'https://accounts.google.com/o/oauth2/v2/auth');
  }

  private get oauthTokenUrl(): string {
    return this.resolveUrl(process.env.GOOGLE_OAUTH_TOKEN_URL, 'https://oauth2.googleapis.com/token');
  }

  private get oauthRevokeUrl(): string {
    return this.resolveUrl(process.env.GOOGLE_OAUTH_REVOKE_URL, 'https://oauth2.googleapis.com/revoke');
  }

  private get oauthUserInfoUrl(): string {
    return this.resolveUrl(process.env.GOOGLE_OAUTH_USERINFO_URL, 'https://openidconnect.googleapis.com/v1/userinfo');
  }

  private get driveApiBase(): string {
    return this.resolveUrl(process.env.GOOGLE_DRIVE_API_BASE_URL, 'https://www.googleapis.com');
  }

  private get clientId(): string {
    const id = process.env.GOOGLE_CLIENT_ID?.trim();
    if (!id) {
      throw new DriveProviderError('GOOGLE_CLIENT_ID is not configured.', 503, 'UNAVAILABLE');
    }
    return id;
  }

  private get clientSecret(): string {
    return process.env.GOOGLE_CLIENT_SECRET?.trim() || '';
  }

  private resolveUrl(override: string | undefined, fallback: string): string {
    const candidate = override?.trim();
    if (!candidate) return fallback;
    if (process.env.NODE_ENV === 'production' && !candidate.startsWith('https://')) {
      throw new DriveProviderError('Production Google API URLs must use HTTPS.', 500, 'BAD_REQUEST');
    }
    return candidate.replace(/\/+$/, '');
  }

  assertNarrowScopes(scopes: string[], purpose: 'SIGN_IN' | 'DRIVE_CONNECT'): void {
    const allowed = new Set<string>(
      purpose === 'SIGN_IN' ? ALLOWED_SIGN_IN_SCOPES : [...ALLOWED_SIGN_IN_SCOPES, ...ALLOWED_DRIVE_SCOPES],
    );
    for (const s of scopes) {
      if (!allowed.has(s)) {
        throw new DriveProviderError(
          `Rejected overly broad or unsupported Google OAuth scope: "${s}". Only narrow drive.file and drive.appdata scopes are allowed.`,
          400,
          'BAD_REQUEST',
        );
      }
    }
  }

  buildAuthorizationUrl(params: {
    redirectUri: string;
    scopes: string[];
    state: string;
    nonce: string;
    codeChallenge: string;
    purpose: 'SIGN_IN' | 'DRIVE_CONNECT';
  }): string {
    this.assertNarrowScopes(params.scopes, params.purpose);
    const url = new URL(this.oauthAuthUrl);
    url.searchParams.set('client_id', this.clientId);
    url.searchParams.set('redirect_uri', params.redirectUri);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', params.scopes.join(' '));
    url.searchParams.set('state', params.state);
    url.searchParams.set('nonce', params.nonce);
    url.searchParams.set('code_challenge', params.codeChallenge);
    url.searchParams.set('code_challenge_method', 'S256');
    url.searchParams.set('access_type', 'offline');
    url.searchParams.set('prompt', params.purpose === 'DRIVE_CONNECT' ? 'consent' : 'select_account');
    return url.toString();
  }

  private mapHttpError(status: number, bodyText: string): DriveProviderError {
    const safe = redactOAuthSecrets(bodyText).slice(0, 240);
    if (status === 401) return new DriveProviderError(`Google authorization expired: ${safe}`, 401, 'AUTH_EXPIRED');
    if (status === 400 && safe.includes('invalid_grant')) {
      return new DriveProviderError('Google authorization revoked or invalid grant.', 401, 'AUTH_REVOKED');
    }
    if (status === 403 && (safe.toLowerCase().includes('quota') || safe.toLowerCase().includes('storagequotaexceeded'))) {
      return new DriveProviderError('Google Drive storage or API quota exhausted.', 507, 'QUOTA_EXHAUSTED');
    }
    if (status === 404) return new DriveProviderError('Google Drive file not found.', 404, 'NOT_FOUND');
    if (status === 507) return new DriveProviderError('Google Drive storage full.', 507, 'QUOTA_EXHAUSTED');
    if (status === 429) return new DriveProviderError('Google Drive rate limit hit (429).', 503, 'QUOTA_EXHAUSTED');
    return new DriveProviderError(`Google API error (${status}): ${safe}`, status >= 500 ? 503 : status, status >= 500 ? 'UNAVAILABLE' : 'BAD_REQUEST');
  }

  async exchangeCode(params: { code: string; redirectUri: string; codeVerifier: string }): Promise<OAuthTokenResponse> {
    const form = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: this.clientId,
      code: params.code,
      redirect_uri: params.redirectUri,
      code_verifier: params.codeVerifier,
    });
    if (this.clientSecret) form.set('client_secret', this.clientSecret);

    let res: Response;
    try {
      res = await fetch(this.oauthTokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form.toString(),
      });
    } catch (e: any) {
      throw new DriveProviderError(`Google OAuth endpoint unreachable: ${e?.message || 'network error'}`, 503, 'UNAVAILABLE');
    }
    const text = await res.text();
    if (!res.ok) throw this.mapHttpError(res.status, text);
    const json = JSON.parse(text);
    return {
      accessToken: json.access_token,
      refreshToken: json.refresh_token,
      expiresIn: Number(json.expires_in || 3600),
      scope: String(json.scope || ''),
      idToken: json.id_token,
    };
  }

  async refreshAccessToken(refreshToken: string): Promise<OAuthTokenResponse> {
    const form = new URLSearchParams({
      grant_type: 'refresh_token',
      client_id: this.clientId,
      refresh_token: refreshToken,
    });
    if (this.clientSecret) form.set('client_secret', this.clientSecret);

    let res: Response;
    try {
      res = await fetch(this.oauthTokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form.toString(),
      });
    } catch (e: any) {
      throw new DriveProviderError(`Google token refresh unreachable: ${e?.message || 'network error'}`, 503, 'UNAVAILABLE');
    }
    const text = await res.text();
    if (!res.ok) throw this.mapHttpError(res.status, text);
    const json = JSON.parse(text);
    return {
      accessToken: json.access_token,
      refreshToken: json.refresh_token,
      expiresIn: Number(json.expires_in || 3600),
      scope: String(json.scope || ''),
    };
  }

  async revokeToken(token: string): Promise<boolean> {
    try {
      const res = await fetch(this.oauthRevokeUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token }).toString(),
      });
      return res.ok;
    } catch (e: any) {
      this.logger.warn(`Google token revoke failed: ${redactOAuthSecrets(e?.message || '')}`);
      return false;
    }
  }

  async fetchUserInfo(accessToken: string): Promise<GoogleUserInfo> {
    const res = await fetch(this.oauthUserInfoUrl, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    const text = await res.text();
    if (!res.ok) throw this.mapHttpError(res.status, text);
    const json = JSON.parse(text);
    return {
      sub: String(json.sub || ''),
      email: String(json.email || ''),
      emailVerified: Boolean(json.email_verified),
    };
  }

  async initResumableUpload(params: {
    accessToken: string;
    fileName: string;
    mimeType: string;
    sizeBytes: number;
    driveArea: 'DRIVE_FILE' | 'APP_DATA';
    appProperties?: Record<string, string>;
  }): Promise<ResumableInitResult> {
    const meta: Record<string, any> = {
      name: params.fileName,
      mimeType: 'application/octet-stream', // Always ciphertext bytes
      ...(params.driveArea === 'APP_DATA' ? { parents: ['appDataFolder'] } : {}),
      ...(params.appProperties ? { appProperties: params.appProperties } : {}),
    };
    let res: Response;
    try {
      res = await fetch(`${this.driveApiBase}/upload/drive/v3/files?uploadType=resumable&fields=id,name,size,mimeType`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${params.accessToken}`,
          'Content-Type': 'application/json; charset=UTF-8',
          'X-Upload-Content-Type': 'application/octet-stream',
          'X-Upload-Content-Length': String(params.sizeBytes),
        },
        body: JSON.stringify(meta),
      });
    } catch (e: any) {
      throw new DriveProviderError(`Google Drive unreachable: ${e?.message || 'network error'}`, 503, 'UNAVAILABLE');
    }
    if (!res.ok) throw this.mapHttpError(res.status, await res.text());
    const location = res.headers.get('location') || '';
    if (!location) throw new DriveProviderError('Google Drive did not return a resumable upload Location URI.', 502, 'UNAVAILABLE');
    return { sessionUri: location };
  }

  async getFileMetadata(accessToken: string, driveFileId: string): Promise<DriveFileMetadata> {
    let res: Response;
    try {
      res = await fetch(
        `${this.driveApiBase}/drive/v3/files/${encodeURIComponent(driveFileId)}?fields=id,name,mimeType,size,appProperties`,
        { headers: { Authorization: `Bearer ${accessToken}` } },
      );
    } catch (e: any) {
      throw new DriveProviderError(`Google Drive unreachable: ${e?.message || 'network error'}`, 503, 'UNAVAILABLE');
    }
    const text = await res.text();
    if (!res.ok) throw this.mapHttpError(res.status, text);
    const json = JSON.parse(text);
    return {
      id: String(json.id),
      name: String(json.name || ''),
      mimeType: String(json.mimeType || 'application/octet-stream'),
      sizeBytes: Number(json.size || 0),
      appProperties: json.appProperties,
    };
  }

  async grantReaderPermission(accessToken: string, driveFileId: string, email: string): Promise<string> {
    const res = await fetch(`${this.driveApiBase}/drive/v3/files/${encodeURIComponent(driveFileId)}/permissions?sendNotificationEmail=false`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ role: 'reader', type: 'user', emailAddress: email }),
    });
    const text = await res.text();
    if (!res.ok) throw this.mapHttpError(res.status, text);
    const json = JSON.parse(text);
    return String(json.id || '');
  }

  async revokePermission(accessToken: string, driveFileId: string, permissionId: string): Promise<void> {
    const res = await fetch(
      `${this.driveApiBase}/drive/v3/files/${encodeURIComponent(driveFileId)}/permissions/${encodeURIComponent(permissionId)}`,
      { method: 'DELETE', headers: { Authorization: `Bearer ${accessToken}` } },
    );
    if (!res.ok && res.status !== 404) throw this.mapHttpError(res.status, await res.text());
  }

  async deleteFile(accessToken: string, driveFileId: string): Promise<void> {
    const res = await fetch(`${this.driveApiBase}/drive/v3/files/${encodeURIComponent(driveFileId)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!res.ok && res.status !== 404) throw this.mapHttpError(res.status, await res.text());
  }

  async getAboutStorageQuota(accessToken: string): Promise<{ limitBytes: number | null; usageBytes: number }> {
    const res = await fetch(`${this.driveApiBase}/drive/v3/about?fields=storageQuota`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    const text = await res.text();
    if (!res.ok) throw this.mapHttpError(res.status, text);
    const q = JSON.parse(text).storageQuota || {};
    return {
      limitBytes: q.limit !== undefined ? Number(q.limit) : null,
      usageBytes: Number(q.usage || 0),
    };
  }
}
