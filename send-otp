const crypto = require('crypto');

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') {
    return { statusCode: 405, body: JSON.stringify({ ok: false, error: 'Method Not Allowed' }) };
  }

  try {
    const { name, enrollmentNumber, email } = JSON.parse(event.body || '{}');
    if (!name || !enrollmentNumber || !email) {
      return { statusCode: 400, body: JSON.stringify({ ok: false, error: 'Missing required fields.' }) };
    }

    const RESEND_API_KEY = process.env.RESEND_API_KEY;
    const OTP_SECRET = process.env.OTP_SECRET;
    const FROM_EMAIL = process.env.FROM_EMAIL || 'IIEST Portal <onboarding@resend.dev>';

    if (!RESEND_API_KEY || !OTP_SECRET) {
      return {
        statusCode: 500,
        body: JSON.stringify({ ok: false, error: 'Server env vars (RESEND_API_KEY, OTP_SECRET) are missing in Netlify.' })
      };
    }

    // Generate 6-digit OTP and 5-minute expiry
    const otp = String(Math.floor(100000 + Math.random() * 900000));
    const expiresAt = Date.now() + 5 * 60 * 1000;
    const cleanEmail = email.trim().toLowerCase();
    const cleanEnroll = enrollmentNumber.trim().toUpperCase();

    // Create HMAC signature so verify-otp can validate without a database
    const payload = `${cleanEmail}|${cleanEnroll}|${otp}|${expiresAt}`;
    const sig = crypto.createHmac('sha256', OTP_SECRET).update(payload).digest('hex');

    // Send email via Resend REST API
    const emailRes = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${RESEND_API_KEY}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        from: FROM_EMAIL,
        to: [cleanEmail],
        subject: 'Your OTP - IIEST Aptitude Practice Portal',
        html: `
          <div style="font-family: Arial, sans-serif; padding: 20px; color: #0a192f;">
            <h2>Hello ${name},</h2>
            <p>Your one-time password (OTP) for Enrollment <strong>${cleanEnroll}</strong> is:</p>
            <div style="font-size: 28px; font-weight: bold; letter-spacing: 6px; padding: 12px 20px; background: #f1f5f9; display: inline-block; border-radius: 8px; margin: 12px 0;">
              ${otp}
            </div>
            <p style="font-size: 13px; color: #475569;">This code expires in 5 minutes. Do not share it with anyone.</p>
          </div>
        `
      })
    });

    if (!emailRes.ok) {
      const errData = await emailRes.json().catch(() => ({}));
      return {
        statusCode: 500,
        body: JSON.stringify({ ok: false, error: errData.message || 'Failed to send email via Resend.' })
      };
    }

    return {
      statusCode: 200,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ok: true,
        message: 'OTP sent successfully.',
        token: `${expiresAt}.${sig}`
      })
    };
  } catch (err) {
    return { statusCode: 500, body: JSON.stringify({ ok: false, error: err.message }) };
  }
};
