export const APP_NAME = 'ZYRO Connect';
export const APP_TAGLINE = 'Connect Beyond Boundaries.';
export const BRAND_COLORS = {
  electricBlue: '#00A3FF',
  cyanGlow: '#00D4FF',
  deepNavy: '#040B1A',
  navySurface: '#0A162E',
  navyElevated: '#102040',
  lightBg: '#F4F7FC',
  lightSurface: '#FFFFFF',
  textDark: '#0A162E',
  textLight: '#F0F6FF',
} as const;

export interface CountryCode {
  code: string;
  dial: string;
  name: string;
  flag: string;
}

export const COUNTRY_CODES: CountryCode[] = [
  { code: 'IN', dial: '+91', name: 'India', flag: '🇮🇳' },
  { code: 'US', dial: '+1', name: 'United States', flag: '🇺🇸' },
  { code: 'GB', dial: '+44', name: 'United Kingdom', flag: '🇬🇧' },
  { code: 'AE', dial: '+971', name: 'UAE', flag: '🇦🇪' },
  { code: 'SG', dial: '+65', name: 'Singapore', flag: '🇸🇬' },
  { code: 'MY', dial: '+60', name: 'Malaysia', flag: '🇲🇾' },
  { code: 'LK', dial: '+94', name: 'Sri Lanka', flag: '🇱🇰' },
  { code: 'BD', dial: '+880', name: 'Bangladesh', flag: '🇧🇩' },
  { code: 'NP', dial: '+977', name: 'Nepal', flag: '🇳🇵' },
  { code: 'AU', dial: '+61', name: 'Australia', flag: '🇦🇺' },
  { code: 'CA', dial: '+1', name: 'Canada', flag: '🇨🇦' },
  { code: 'DE', dial: '+49', name: 'Germany', flag: '🇩🇪' },
  { code: 'FR', dial: '+33', name: 'France', flag: '🇫🇷' },
  { code: 'JP', dial: '+81', name: 'Japan', flag: '🇯🇵' },
  { code: 'SA', dial: '+966', name: 'Saudi Arabia', flag: '🇸🇦' },
  { code: 'QA', dial: '+974', name: 'Qatar', flag: '🇶🇦' },
  { code: 'OM', dial: '+968', name: 'Oman', flag: '🇴🇲' },
  { code: 'KW', dial: '+965', name: 'Kuwait', flag: '🇰🇼' },
  { code: 'ID', dial: '+62', name: 'Indonesia', flag: '🇮🇩' },
  { code: 'PH', dial: '+63', name: 'Philippines', flag: '🇵🇭' },
];

export type ConversationType = 'DIRECT' | 'GROUP' | 'COMMUNITY_ANNOUNCEMENT' | 'CHANNEL';
export type MessageType =
  | 'TEXT'
  | 'IMAGE'
  | 'VIDEO'
  | 'AUDIO'
  | 'VOICE'
  | 'DOCUMENT'
  | 'CONTACT'
  | 'LOCATION'
  | 'POLL'
  | 'EVENT'
  | 'SYSTEM';
export type ReceiptStatus = 'SENT' | 'DELIVERED' | 'READ';
export type AdminRole =
  | 'SUPER_ADMIN'
  | 'SECURITY_ADMIN'
  | 'MODERATION_ADMIN'
  | 'SUPPORT_AGENT'
  | 'BUSINESS_VERIFICATION_ADMIN'
  | 'READ_ONLY_ANALYST';

export type AccountMode = 'PERSONAL' | 'STUDENT' | 'BUSINESS';

export interface EncryptedEnvelope {
  /** Protocol version: e2ee-ecdh-p256-aes256gcm-v1 */
  protocol: string;
  /** Base64 ciphertext */
  ciphertext: string;
  /** Base64 12-byte GCM IV */
  iv: string;
  /** Sender device ephemeral/identity public key JWK string or ID */
  senderDeviceId: string;
  /** Optional recipient device IDs for multi-device fan-out keys */
  recipientDeviceKeyWraps?: Record<string, string>;
  /** Indicates plaintext-fallback only for public channels or unencrypted system messages */
  isEncrypted: boolean;
}

export interface SafetyNumberResult {
  digits: string;
  grouped: string;
  fingerprintHex: string;
}

/**
 * Formats a SHA-256 hex digest of sorted identity public keys into a 60-digit safety number
 * grouped in 5-digit blocks (similar in usability to audited messaging apps).
 */
export function formatSafetyNumberFromHash(hashHex: string): SafetyNumberResult {
  const clean = hashHex.replace(/[^a-fA-F0-9]/g, '').padEnd(64, '0').slice(0, 64);
  let digits = '';
  for (let i = 0; i < 12; i++) {
    const slice = clean.slice(i * 5, i * 5 + 5);
    const num = parseInt(slice, 16) % 100000;
    digits += String(num).padStart(5, '0');
  }
  const grouped = digits.match(/.{1,5}/g)?.join(' ') ?? digits;
  return {
    digits,
    grouped,
    fingerprintHex: clean.slice(0, 16).toUpperCase(),
  };
}
