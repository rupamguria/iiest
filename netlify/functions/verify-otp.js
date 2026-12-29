const crypto = require('crypto');

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') {
    return { statusCode: 405, body: JSON.stringify({ ok: false, error: 'Method Not Allowed' }) };
  }

  try {
    const { email, enrollmentNumber, otp, token } = JSON.parse(event.body || '{}');
    if (!email || !enrollmentNumber || !otp || !token) {
      return { statusCode: 400, body: JSON.stringify({ ok: false, error: 'Missing verification fields.' }) };
    }

    const OTP_SECRET = process.env.OTP_SECRET;
    if (!OTP_SECRET) {
      return { statusCode: 500, body: JSON.stringify({ ok: false, error: 'OTP_SECRET env var missing in Netlify.' }) };
    }

    const [expiresAtStr, receivedSig] = String(token).split('.');
    const expiresAt = Number(expiresAtStr);
    if (!expiresAt || !receivedSig || Date.now() > expiresAt) {
      return { statusCode: 400, body: JSON.stringify({ ok: false, error: 'OTP has expired. Please request a new one.' }) };
    }

    const cleanEmail = email.trim().toLowerCase();
    const cleanEnroll = enrollmentNumber.trim().toUpperCase();
    const payload = `${cleanEmail}|${cleanEnroll}|${String(otp).trim()}|${expiresAt}`;
    const expectedSig = crypto.createHmac('sha256', OTP_SECRET).update(payload).digest('hex');

    if (receivedSig !== expectedSig) {
      return { statusCode: 400, body: JSON.stringify({ ok: false, error: 'Invalid OTP. Please check and try again.' }) };
    }

    return {
      statusCode: 200,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ok: true })
    };
  } catch (err) {
    return { statusCode: 500, body: JSON.stringify({ ok: false, error: err.message }) };
  }
};
