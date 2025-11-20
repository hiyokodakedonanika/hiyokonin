const express = require("express");
const axios = require("axios");
const crypto = require("crypto");
const fs = require("fs-extra");
require("dotenv").config();

const app = express();
app.use(express.json());
app.use(express.static("public"));

const IP_STORE = "ipStore.json";
if (!fs.existsSync(IP_STORE)) fs.writeJSONSync(IP_STORE, {});

const client_id = process.env.DISCORD_CLIENT_ID;
const client_secret = process.env.DISCORD_CLIENT_SECRET;
const redirect_uri = process.env.REDIRECT_URI;
const roleWebhook = process.env.ROLE_WEBHOOK;

// ---- IP制限：同じIPが1日に1回しか認証できない ----
function getHashedIP(ip) {
  return crypto.createHash("sha256").update(ip).digest("hex");
}

function canUse(ip_hash) {
  const data = fs.readJSONSync(IP_STORE);
  const now = Date.now();

  if (!data[ip_hash]) {
    data[ip_hash] = { last: 0 };
    fs.writeJSONSync(IP_STORE, data);
  }

  const diff = now - data[ip_hash].last;

  // 24時間 = 86400000 ms
  return diff > 86400000;
}

function setUsed(ip_hash) {
  const data = fs.readJSONSync(IP_STORE);
  data[ip_hash].last = Date.now();
  fs.writeJSONSync(IP_STORE, data);
}

// ---- 認証開始 ----
app.get("/auth", (req, res) => {
  const ip = req.headers["x-forwarded-for"] || req.connection.remoteAddress;
  const ip_hash = getHashedIP(ip);

  if (!canUse(ip_hash)) {
    return res.send("あなたのIPは24時間の制限中です。\nあとでまた来てね。");
  }

  const url =
    "https://discord.com/api/oauth2/authorize" +
    `?client_id=${client_id}&redirect_uri=${encodeURIComponent(
      redirect_uri
    )}&response_type=code&scope=identify`;

  res.redirect(url);
});

// ---- 認証コールバック ----
app.get("/callback", async (req, res) => {
  const ip = req.headers["x-forwarded-for"] || req.connection.remoteAddress;
  const ip_hash = getHashedIP(ip);

  if (!canUse(ip_hash)) {
    return res.send("IP制限中です。");
  }

  const code = req.query.code;
  if (!code) return res.send("エラー：codeがありません。");

  try {
    // 1. トークン取得
    const tokenRes = await axios.post(
      "https://discord.com/api/oauth2/token",
      new URLSearchParams({
        client_id,
        client_secret,
        grant_type: "authorization_code",
        code,
        redirect_uri
      }),
      {
        headers: { "Content-Type": "application/x-www-form-urlencoded" }
      }
    );

    const access_token = tokenRes.data.access_token;

    // 2. ユーザー情報取得
    const userRes = await axios.get("https://discord.com/api/users/@me", {
      headers: { Authorization: `Bearer ${access_token}` }
    });

    const user_id = userRes.data.id;

    // ---- Botへロール付与リクエスト ----
    await axios.post(roleWebhook, { user_id });

    // ---- IPを使用済みに更新 ----
    setUsed(ip_hash);

    res.send(`
      <h1>認証成功！</h1>
      <p>あなたのアカウント（ID: ${user_id}）にはロールが付与されます。</p>
    `);
  } catch (err) {
    console.log(err);
    res.send("認証エラー");
  }
});

// ---- サーバー起動 ----
app.listen(3000, () => {
  console.log("認証サイト起動: http://localhost:3000");
});
