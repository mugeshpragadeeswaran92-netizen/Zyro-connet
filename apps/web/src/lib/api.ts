export const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:4000';
export const WS_BASE = process.env.NEXT_PUBLIC_WS_URL || 'http://localhost:4000';

export function getAccessToken(): string | null {
  if (typeof window === 'undefined') return null;
  return localStorage.getItem('zyro_access_token');
}

export function getRefreshToken(): string | null {
  if (typeof window === 'undefined') return null;
  return localStorage.getItem('zyro_refresh_token');
}

export function saveAuthSession(data: { accessToken: string; refreshToken: string; deviceId: string; user: any }) {
  localStorage.setItem('zyro_access_token', data.accessToken);
  localStorage.setItem('zyro_refresh_token', data.refreshToken);
  localStorage.setItem('zyro_device_id', data.deviceId);
  localStorage.setItem('zyro_user', JSON.stringify(data.user));
}

export function clearAuthSession() {
  localStorage.removeItem('zyro_access_token');
  localStorage.removeItem('zyro_refresh_token');
  localStorage.removeItem('zyro_device_id');
  localStorage.removeItem('zyro_user');
}

export async function apiFetch<T = any>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getAccessToken();
  const headers: Record<string, string> = {
    ...(options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers as Record<string, string> | undefined),
  };

  let res = await fetch(`${API_BASE}/api${path}`, { ...options, headers });

  if (res.status === 401 && getRefreshToken()) {
    const refreshRes = await fetch(`${API_BASE}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: getRefreshToken() }),
    });
    if (refreshRes.ok) {
      const refreshed = await refreshRes.json();
      localStorage.setItem('zyro_access_token', refreshed.accessToken);
      localStorage.setItem('zyro_refresh_token', refreshed.refreshToken);
      headers.Authorization = `Bearer ${refreshed.accessToken}`;
      res = await fetch(`${API_BASE}/api${path}`, { ...options, headers });
    } else {
      clearAuthSession();
    }
  }

  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      msg = Array.isArray(err.message) ? err.message.join(', ') : err.message || msg;
    } catch {}
    throw new Error(msg);
  }
  return res.json();
}
