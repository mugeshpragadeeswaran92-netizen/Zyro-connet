export const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:4000';
export const WS_BASE = process.env.NEXT_PUBLIC_WS_URL || 'http://localhost:4000';

export function getAccessToken(): string | null {
  if (typeof window === 'undefined') return null;
  return localStorage.getItem('zyro_access_token');
}

function getCookie(name: string): string | null {
  if (typeof document === 'undefined') return null;
  const parts = document.cookie ? document.cookie.split('; ') : [];
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx > 0 && part.slice(0, idx) === name) {
      return decodeURIComponent(part.slice(idx + 1));
    }
  }
  return null;
}

export function saveAuthSession(data: { accessToken: string; refreshToken?: string; deviceId: string; user: any }) {
  localStorage.setItem('zyro_access_token', data.accessToken);
  // V2.6 Security: NEVER store refresh tokens in localStorage; backend issues HttpOnly cookie zyro_rt + zyro_csrf.
  localStorage.removeItem('zyro_refresh_token');
  localStorage.setItem('zyro_device_id', data.deviceId);
  localStorage.setItem('zyro_user', JSON.stringify(data.user));
}

export function clearAuthSession() {
  const csrf = getCookie('zyro_csrf');
  const token = getAccessToken();
  if (token) {
    fetch(`${API_BASE}/api/auth/logout`, {
      method: 'POST',
      credentials: 'include',
      headers: {
        Authorization: `Bearer ${token}`,
        ...(csrf ? { 'x-zyro-csrf': csrf } : {}),
      },
    }).catch(() => {});
  }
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

  let res = await fetch(`${API_BASE}/api${path}`, {
    ...options,
    credentials: 'include',
    headers,
  });

  if (res.status === 401) {
    const csrf = getCookie('zyro_csrf');
    if (csrf) {
      const refreshRes = await fetch(`${API_BASE}/api/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'x-zyro-csrf': csrf,
        },
        body: JSON.stringify({}),
      });
      if (refreshRes.ok) {
        const refreshed = await refreshRes.json();
        localStorage.setItem('zyro_access_token', refreshed.accessToken);
        localStorage.removeItem('zyro_refresh_token');
        headers.Authorization = `Bearer ${refreshed.accessToken}`;
        res = await fetch(`${API_BASE}/api${path}`, {
          ...options,
          credentials: 'include',
          headers,
        });
      } else {
        clearAuthSession();
      }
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
