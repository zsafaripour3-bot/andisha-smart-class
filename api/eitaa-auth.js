
const crypto = require("crypto");

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST") {
    return res.status(405).json({
      success: false,
      error: "Method not allowed"
    });
  }

  const botToken = process.env.EITAA_BOT_TOKEN;

  if (!botToken) {
    return res.status(500).json({
      success: false,
      error: "Server configuration incomplete"
    });
  }

  try {
    const initData = req.body && req.body.initData;

    if (
      typeof initData !== "string" ||
      initData.length === 0 ||
      initData.length > 10000
    ) {
      return res.status(400).json({
        success: false,
        error: "Invalid initialization data"
      });
    }

    const params = new URLSearchParams(initData);
    const entries = [...params.entries()];

    // Reject duplicate parameter names.
    const keys = entries.map(([key]) => key);
    if (new Set(keys).size !== keys.length) {
      return res.status(401).json({
        success: false,
        error: "Invalid authentication data"
      });
    }

    const receivedHash = params.get("hash");

    if (!receivedHash || !/^[a-f0-9]{64}$/i.test(receivedHash)) {
      return res.status(401).json({
        success: false,
        error: "Invalid authentication data"
      });
    }

    params.delete("hash");

    const dataCheckString = [...params.entries()]
      .map(([key, value]) => `${key}=${value}`)
      .sort()
      .join("\n");

    const secretKey = crypto
      .createHmac("sha256", "WebAppData")
      .update(botToken)
      .digest();

    const calculatedHash = crypto
      .createHmac("sha256", secretKey)
      .update(dataCheckString)
      .digest();

    const suppliedHash = Buffer.from(receivedHash, "hex");

    if (
      suppliedHash.length !== calculatedHash.length ||
      !crypto.timingSafeEqual(calculatedHash, suppliedHash)
    ) {
      return res.status(401).json({
        success: false,
        error: "Authentication failed"
      });
    }

    const authDate = Number(params.get("auth_date"));
    const now = Math.floor(Date.now() / 1000);
    const maxAge = 3600;

    if (
      !Number.isSafeInteger(authDate) ||
      authDate > now + 60 ||
      now - authDate > maxAge
    ) {
      return res.status(401).json({
        success: false,
        error: "Authentication data expired or invalid"
      });
    }

    let user = null;
    const userText = params.get("user");

    if (userText) {
      try {
        user = JSON.parse(userText);
      } catch {
        return res.status(401).json({
          success: false,
          error: "Invalid user data"
        });
      }
    }

    return res.status(200).json({
      success: true,
      authenticated: true,
      user: user
        ? {
            id: user.id,
            first_name: user.first_name,
            username: user.username
          }
        : null
    });

  } catch (error) {
    return res.status(500).json({
      success: false,
      error: "Internal server error"
    });
  }
};

