import { Logger } from '@nestjs/common';
import { isProduction } from '../common/config';

export interface SmsSendResult {
  provider: string;
  delivered: boolean;
  messageId?: string;
}

const logger = new Logger('SmsProvider');

/**
 * Production SMS OTP Adapter supporting Twilio and MSG91 via native fetch.
 * Strictly refuses dev_log fallback when NODE_ENV=production.
 */
export async function sendOtpSms(phoneE164: string, code: string, ttlSeconds: number): Promise<SmsSendResult> {
  const provider = (process.env.SMS_PROVIDER || (isProduction() ? '' : 'dev_log')).toLowerCase();

  if (provider === 'twilio') {
    const sid = process.env.TWILIO_ACCOUNT_SID;
    const token = process.env.TWILIO_AUTH_TOKEN;
    const from = process.env.TWILIO_FROM_NUMBER;
    if (!sid || !token || !from) {
      throw new Error('Twilio SMS_PROVIDER selected, but TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, or TWILIO_FROM_NUMBER is missing.');
    }
    const auth = Buffer.from(`${sid}:${token}`).toString('base64');
    const body = new URLSearchParams({
      To: phoneE164,
      From: from,
      Body: `Your ZYRO Connect verification code is ${code}. Expires in ${Math.round(ttlSeconds / 60)} minutes. Do not share this code.`,
    });
    const res = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`, {
      method: 'POST',
      headers: {
        Authorization: `Basic ${auth}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: body.toString(),
    });
    if (!res.ok) {
      throw new Error(`Twilio SMS delivery failed with HTTP ${res.status}`);
    }
    const data: any = await res.json();
    return { provider: 'twilio', delivered: true, messageId: data.sid };
  }

  if (provider === 'msg91') {
    const authKey = process.env.MSG91_AUTH_KEY;
    const templateId = process.env.MSG91_TEMPLATE_ID;
    if (!authKey || !templateId) {
      throw new Error('MSG91 SMS_PROVIDER selected, but MSG91_AUTH_KEY or MSG91_TEMPLATE_ID is missing.');
    }
    const mobileDigits = phoneE164.replace(/\D/g, '');
    const res = await fetch('https://control.msg91.com/api/v5/otp', {
      method: 'POST',
      headers: {
        authkey: authKey,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        template_id: templateId,
        mobile: mobileDigits,
        otp: code,
      }),
    });
    if (!res.ok) {
      throw new Error(`MSG91 SMS delivery failed with HTTP ${res.status}`);
    }
    const data: any = await res.json();
    return { provider: 'msg91', delivered: true, messageId: data.request_id };
  }

  if (isProduction()) {
    throw new Error('Production SMS delivery requires SMS_PROVIDER=twilio or SMS_PROVIDER=msg91 with valid credentials.');
  }

  // Non-production dev_log only (never prints OTP in production!)
  logger.log(`[DEV SMS] OTP challenge queued for ${phoneE164} (expires in ${ttlSeconds}s)`);
  return { provider: 'dev_log', delivered: false };
}
