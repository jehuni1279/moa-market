const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const path = require("path");
const crypto = require("crypto");

const app = express();
// Render 프록시 뒤에서도 HTTPS 세션 쿠키가 정상 설정되도록 합니다.
app.set("trust proxy", 1);
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET;
if (!SESSION_SECRET && process.env.NODE_ENV === "production") {
  throw new Error("운영 환경에서는 SESSION_SECRET 환경변수를 반드시 설정하세요.");
}
const db = new Database(path.join(__dirname, "moa-market.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  nickname TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS user_profiles (
  user_id INTEGER PRIMARY KEY REFERENCES users(id),
  neighborhood TEXT NOT NULL DEFAULT '동네 미설정'
);
CREATE TABLE IF NOT EXISTS favorites (
  user_id INTEGER NOT NULL REFERENCES users(id),
  product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(user_id, product_id)
);
CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  price INTEGER NOT NULL CHECK(price >= 0),
  category TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  emoji TEXT NOT NULL DEFAULT '📦',
  location TEXT NOT NULL DEFAULT '지역 미설정',
  image_data TEXT,
  seller_id INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
const userColumns = db.prepare("PRAGMA table_info(users)").all().map(c => c.name);
if (!userColumns.includes("username")) db.exec("ALTER TABLE users ADD COLUMN username TEXT");
db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username) WHERE username IS NOT NULL");

db.exec(`
CREATE TABLE IF NOT EXISTS dm_conversations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_a INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  user_b INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(user_a,user_b),
  CHECK(user_a < user_b)
);
CREATE TABLE IF NOT EXISTS dm_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  conversation_id INTEGER NOT NULL REFERENCES dm_conversations(id) ON DELETE CASCADE,
  sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_dm_messages ON dm_messages(conversation_id,id);
`);

const productColumns = db.prepare("PRAGMA table_info(products)").all().map(c => c.name);
if (!productColumns.includes("image_data")) db.exec("ALTER TABLE products ADD COLUMN image_data TEXT");
db.exec(`
CREATE TABLE IF NOT EXISTS conversations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  product_id INTEGER NOT NULL REFERENCES products(id),
  buyer_id INTEGER NOT NULL REFERENCES users(id),
  seller_id INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(product_id, buyer_id)
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  sender_id INTEGER NOT NULL REFERENCES users(id),
  body TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id,id);

CREATE TABLE IF NOT EXISTS moa_wallets (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  balance INTEGER NOT NULL DEFAULT 10000 CHECK(balance >= 0)
);
CREATE TABLE IF NOT EXISTS moa_bet_matches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  league TEXT NOT NULL,
  home_team TEXT NOT NULL,
  away_team TEXT NOT NULL,
  home_odds REAL NOT NULL,
  draw_odds REAL NOT NULL,
  away_odds REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'open'
);
CREATE TABLE IF NOT EXISTS moa_bets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  match_id INTEGER NOT NULL REFERENCES moa_bet_matches(id),
  selection TEXT NOT NULL,
  stake INTEGER NOT NULL,
  odds REAL NOT NULL,
  potential_payout INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT '대기',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY);
`);
// 요청에 따라 기존 샘플/판매 게시글을 최초 한 번만 비웁니다. 회원 계정은 유지합니다.
const cleared = db.prepare("SELECT 1 FROM schema_migrations WHERE name='clear_old_listings_v1'").get();
if (!cleared) {
  db.transaction(() => {
    db.prepare("DELETE FROM favorites").run();
    db.prepare("DELETE FROM products").run();
    db.prepare("INSERT INTO schema_migrations(name) VALUES ('clear_old_listings_v1')").run();
  })();
}
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "7mb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: __dirname }),
  secret: SESSION_SECRET || "development-only-change-this-secret",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));
app.use(express.static(path.join(__dirname, "public")));

const cleanUser = u => ({ id: u.id, username: u.username || (u.email || "").split("@")[0], nickname: u.nickname });
const requireAuth = (req,res,next) => req.session.user ? next() : res.status(401).json({error:"로그인이 필요합니다."});
db.exec(`
CREATE TABLE IF NOT EXISTS private_passkeys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id TEXT NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS private_vaults (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  envelope TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);



const b64url = value => Buffer.from(value).toString("base64url");
const fromB64url = value => Buffer.from(String(value||""), "base64url");
const webauthnOrigin = req => `https://${req.get("host")}`;
const webauthnRpId = req => req.hostname;
function validClientData(encoded, expectedType, challenge, origin) {
  const data = JSON.parse(fromB64url(encoded).toString("utf8"));
  return data.type === expectedType && data.challenge === challenge && data.origin === origin;
}
app.post("/api/passkeys/register/options", requireAuth, (req,res) => {
  const challenge = b64url(crypto.randomBytes(32));
  req.session.passkeyChallenge = challenge;
  const user = req.session.user;
  res.json({challenge, rp:{name:"모아금고",id:webauthnRpId(req)}, user:{id:b64url(Buffer.from(String(user.id))),name:user.username,displayName:user.nickname}, pubKeyCredParams:[{type:"public-key",alg:-7},{type:"public-key",alg:-257}], timeout:60000, attestation:"none", authenticatorSelection:{authenticatorAttachment:"platform",residentKey:"preferred",userVerification:"required"}});
});
app.post("/api/passkeys/register/verify", requireAuth, (req,res) => {
  try {
    const {credentialId,clientDataJSON,authenticatorData,publicKey} = req.body||{};
    const challenge=req.session.passkeyChallenge;
    if(!challenge||!credentialId||!clientDataJSON||!authenticatorData||!publicKey) return res.status(400).json({error:"인증 등록 정보가 부족합니다."});
    if(!validClientData(clientDataJSON,"webauthn.create",challenge,webauthnOrigin(req))) return res.status(400).json({error:"인증 출처 또는 요청값이 일치하지 않습니다."});
    const auth=fromB64url(authenticatorData), rpHash=crypto.createHash("sha256").update(webauthnRpId(req)).digest();
    if(auth.length<37||!auth.subarray(0,32).equals(rpHash)||(auth[32]&0x05)!==0x05) return res.status(400).json({error:"기기 생체인증 확인에 실패했습니다."});
    const der=fromB64url(publicKey);
    const key=crypto.createPublicKey({key:der,format:"der",type:"spki"});
    if(!["ec","rsa"].includes(key.asymmetricKeyType)) return res.status(400).json({error:"지원하지 않는 인증 키입니다."});
    const count=auth.readUInt32BE(33);
    db.prepare("INSERT INTO private_passkeys(user_id,credential_id,public_key,sign_count) VALUES (?,?,?,?)").run(req.session.user.id,credentialId,der.toString("base64"),count);
    delete req.session.passkeyChallenge;
    res.json({ok:true});
  } catch(e) { res.status(400).json({error:"Face ID 등록에 실패했습니다. 기기에서 패스키를 지원하는지 확인해 주세요."}); }
});
app.post("/api/passkeys/auth/options", requireAuth, (req,res) => {
  const keys=db.prepare("SELECT credential_id FROM private_passkeys WHERE user_id=?").all(req.session.user.id);
  if(!keys.length) return res.status(404).json({error:"등록된 Face ID가 없습니다."});
  const challenge=b64url(crypto.randomBytes(32)); req.session.passkeyChallenge=challenge;
  res.json({challenge,rpId:webauthnRpId(req),timeout:60000,userVerification:"required",allowCredentials:keys.map(k=>({type:"public-key",id:k.credential_id,transports:["internal"]}))});
});
app.post("/api/passkeys/auth/verify", requireAuth, (req,res) => {
  try {
    const {credentialId,clientDataJSON,authenticatorData,signature}=req.body||{};
    const challenge=req.session.passkeyChallenge;
    if(!challenge||!credentialId||!clientDataJSON||!authenticatorData||!signature) return res.status(400).json({error:"인증 정보가 부족합니다."});
    if(!validClientData(clientDataJSON,"webauthn.get",challenge,webauthnOrigin(req))) return res.status(400).json({error:"인증 출처 또는 요청값이 일치하지 않습니다."});
    const row=db.prepare("SELECT * FROM private_passkeys WHERE user_id=? AND credential_id=?").get(req.session.user.id,credentialId);
    if(!row) return res.status(403).json({error:"등록된 기기가 아닙니다."});
    const auth=fromB64url(authenticatorData), rpHash=crypto.createHash("sha256").update(webauthnRpId(req)).digest();
    if(auth.length<37||!auth.subarray(0,32).equals(rpHash)||(auth[32]&0x05)!==0x05) return res.status(403).json({error:"Face ID 본인 확인에 실패했습니다."});
    const count=auth.readUInt32BE(33);
    if(row.sign_count&&count&&count<=row.sign_count) return res.status(403).json({error:"인증 기기 카운터가 올바르지 않습니다."});
    const clientHash=crypto.createHash("sha256").update(fromB64url(clientDataJSON)).digest();
    const signed=Buffer.concat([auth,clientHash]);
    const key=crypto.createPublicKey({key:Buffer.from(row.public_key,"base64"),format:"der",type:"spki"});
    if(!crypto.verify("sha256",signed,key,fromB64url(signature))) return res.status(403).json({error:"Face ID 서명 검증에 실패했습니다."});
    db.prepare("UPDATE private_passkeys SET sign_count=? WHERE id=?").run(count,row.id);
    delete req.session.passkeyChallenge;
    res.json({ok:true,verified:true});
  } catch(e) { res.status(400).json({error:"Face ID 확인 중 오류가 발생했습니다."}); }
});
app.get("/api/passkeys/status", requireAuth, (req,res) => {
  const row=db.prepare("SELECT created_at FROM private_passkeys WHERE user_id=? ORDER BY id DESC LIMIT 1").get(req.session.user.id);
  res.json({enabled:!!row,createdAt:row?.created_at||null});
});
app.delete("/api/passkeys", requireAuth, (req,res) => {
  db.prepare("DELETE FROM private_passkeys WHERE user_id=?").run(req.session.user.id);
  res.json({ok:true});
});


function ensureCasinoWallet(userId) {
  db.prepare("INSERT OR IGNORE INTO casino_wallets(user_id,balance) VALUES (?,10000)").run(userId);
}
db.exec(`
CREATE TABLE IF NOT EXISTS casino_wallets (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  balance INTEGER NOT NULL DEFAULT 10000 CHECK(balance >= 0),
  last_daily TEXT
);
CREATE TABLE IF NOT EXISTS casino_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  game TEXT NOT NULL,
  stake INTEGER NOT NULL,
  payout INTEGER NOT NULL,
  result TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_casino_history_user ON casino_history(user_id,id);
`);
app.get("/api/casino/state", requireAuth, (req,res) => {
  ensureCasinoWallet(req.session.user.id);
  const wallet=db.prepare("SELECT balance,last_daily FROM casino_wallets WHERE user_id=?").get(req.session.user.id);
  const history=db.prepare("SELECT game,stake,payout,result,created_at FROM casino_history WHERE user_id=? ORDER BY id DESC LIMIT 12").all(req.session.user.id);
  res.json({balance:wallet.balance,dailyAvailable:wallet.last_daily!==new Date().toISOString().slice(0,10),history});
});
app.post("/api/casino/daily", requireAuth, (req,res) => {
  const id=req.session.user.id, today=new Date().toISOString().slice(0,10);
  ensureCasinoWallet(id);
  const wallet=db.prepare("SELECT balance,last_daily FROM casino_wallets WHERE user_id=?").get(id);
  if(wallet.last_daily===today) return res.status(409).json({error:"오늘 무료 칩을 이미 받았어요.",balance:wallet.balance});
  db.prepare("UPDATE casino_wallets SET balance=balance+1000,last_daily=? WHERE user_id=?").run(today,id);
  const balance=db.prepare("SELECT balance FROM casino_wallets WHERE user_id=?").get(id).balance;
  db.prepare("INSERT INTO casino_history(user_id,game,stake,payout,result) VALUES (?,?,?,?,?)").run(id,"보너스",0,1000,"무료 칩 1,000개 지급");
  res.json({ok:true,balance});
});
const casinoCard=()=>crypto.randomInt(1,14);
const casinoCardValue=n=>n>10?10:n===1?11:n;
app.post("/api/casino/play", requireAuth, (req,res) => {
  const id=req.session.user.id, body=req.body||{}, game=String(body.game||""), stake=Number(body.stake), choice=String(body.choice||"");
  if(!["slots","roulette","blackjack","baccarat"].includes(game)) return res.status(400).json({error:"게임을 선택해 주세요."});
  if(!Number.isSafeInteger(stake)||stake<10||stake>5000) return res.status(400).json({error:"한 번에 10~5,000칩만 사용할 수 있어요."});
  if(game==="roulette"&&!["red","black","green"].includes(choice)) return res.status(400).json({error:"룰렛 색상을 선택해 주세요."});
  if(game==="baccarat"&&!["player","banker","tie"].includes(choice)) return res.status(400).json({error:"플레이어·뱅커·타이를 선택해 주세요."});
  ensureCasinoWallet(id);
  const wallet=db.prepare("SELECT balance FROM casino_wallets WHERE user_id=?").get(id);
  if(wallet.balance<stake) return res.status(400).json({error:"보유 칩이 부족해요."});
  let payout=0, result="", detail={};
  if(game==="slots"){
    const symbols=["🍒","🍋","🔔","⭐","💎","7️⃣"], reels=Array.from({length:3},()=>symbols[crypto.randomInt(symbols.length)]);
    const mult=reels.every(x=>x===reels[0])?(reels[0]==="7️⃣"?10:reels[0]==="💎"?7:5):new Set(reels).size===2?2:0;
    payout=stake*mult; result=mult?"슬롯 당첨":"슬롯 아쉽네요"; detail={reels,mult};
  } else if(game==="roulette"){
    const number=crypto.randomInt(37), color=number===0?"green":number%2?"red":"black", win=color===choice;
    payout=win?stake*(choice==="green"?14:2):0; result="룰렛 "+number+" · "+color+(win?" 당첨":" 낙첨"); detail={number,color,choice,win};
  } else if(game==="baccarat"){
    const player=crypto.randomInt(10), banker=crypto.randomInt(10), winner=player===banker?"tie":player>banker?"player":"banker", win=winner===choice;
    payout=win?stake*(choice==="tie"?8:2):0; result="플레이어 "+player+" : "+banker+" 뱅커 · "+winner+(win?" 적중":" 낙첨"); detail={player,banker,winner,choice,win};
  } else {
    const p=[casinoCard(),casinoCard()], d=[casinoCard(),casinoCard()];
    const total=a=>a.reduce((s,n)=>s+casinoCardValue(n),0);
    const score=a=>{let v=total(a),aces=a.filter(n=>n===1).length;while(v>21&&aces-->0)v-=10;return v;};
    while(score(d)<17)d.push(casinoCard());
    const ps=score(p), ds=score(d), win=ps<=21&&(ds>21||ps>ds), tie=ps===ds;
    payout=win?stake*2:tie?stake:0;
    result=ps>21?"플레이어 버스트":ds>21||ps>ds?"블랙잭 승리":tie?"무승부":"딜러 승리";
    detail={playerCards:p,dealerCards:d,playerScore:ps,dealerScore:ds,win,tie};
  }
  const newBalance=wallet.balance-stake+payout;
  db.transaction(()=>{
    db.prepare("UPDATE casino_wallets SET balance=? WHERE user_id=?").run(newBalance,id);
    db.prepare("INSERT INTO casino_history(user_id,game,stake,payout,result) VALUES (?,?,?,?,?)").run(id,game,stake,payout,result);
  })();
  res.json({ok:true,balance:newBalance,payout,net:payout-stake,result,detail});
});

app.get("/api/health", (req,res) => res.json({ok:true, service:"moa-market"}));
app.get("/api/vault", requireAuth, (req,res) => {
  const row=db.prepare("SELECT envelope,updated_at FROM private_vaults WHERE user_id=?").get(req.session.user.id);
  res.json({envelope:row ? JSON.parse(row.envelope) : null, updatedAt:row?.updated_at || null});
});
app.put("/api/vault", requireAuth, (req,res) => {
  const envelope=(req.body||{}).envelope;
  if (!envelope || envelope.v!==1 || typeof envelope.salt!=="string" || typeof envelope.iv!=="string" || typeof envelope.ciphertext!=="string" ||
      envelope.salt.length>100 || envelope.iv.length>100 || envelope.ciphertext.length>2000000) {
    return res.status(400).json({error:"암호화된 보관함 데이터 형식이 올바르지 않습니다."});
  }
  try {
    const decoded=Buffer.from(envelope.ciphertext,"base64");
    if(decoded.length<16 || !/^[A-Za-z0-9+/]+=*$/.test(envelope.ciphertext)) throw new Error("invalid");
    db.prepare("INSERT INTO private_vaults(user_id,envelope,updated_at) VALUES (?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET envelope=excluded.envelope,updated_at=CURRENT_TIMESTAMP")
      .run(req.session.user.id,JSON.stringify(envelope));
    res.json({ok:true});
  } catch {
    res.status(400).json({error:"보관함 저장 데이터가 올바르지 않습니다."});
  }
});


function ensureMoaWallet(userId) {
  db.prepare("INSERT OR IGNORE INTO moa_wallets(user_id,balance) VALUES (?,10000)").run(userId);
}
const demoMatches = [
  ["가상 프리미어 리그","서울 블루윙즈","부산 웨이브",1.85,3.20,2.65],
  ["가상 챔피언스 컵","인천 유나이티드","대전 스타즈",2.10,3.10,2.25],
  ["가상 농구 리그","서울 호크스","부산 타이탄즈",1.75,0,2.05],
  ["가상 아이스하키 리그","인천 프로스트","수원 블레이즈",2.00,0,1.95]
];
for (const m of demoMatches) {
  if (!db.prepare("SELECT 1 FROM moa_bet_matches WHERE league=? AND home_team=? AND away_team=?").get(m[0],m[1],m[2])) {
    db.prepare("INSERT INTO moa_bet_matches(league,home_team,away_team,home_odds,draw_odds,away_odds) VALUES (?,?,?,?,?,?)").run(...m);
  }
}
app.get("/api/moa-bet", requireAuth, (req,res) => {
  ensureMoaWallet(req.session.user.id);
  const wallet=db.prepare("SELECT balance FROM moa_wallets WHERE user_id=?").get(req.session.user.id);
  const matches=db.prepare("SELECT * FROM moa_bet_matches WHERE status='open' ORDER BY id").all();
  const bets=db.prepare("SELECT b.id,b.selection,b.stake,b.odds,b.potential_payout,b.status,b.created_at,m.home_team,m.away_team,m.league FROM moa_bets b JOIN moa_bet_matches m ON m.id=b.match_id WHERE b.user_id=? ORDER BY b.id DESC LIMIT 30").all(req.session.user.id);
  res.json({balance:wallet.balance,matches,bets});
});
app.post("/api/moa-bet", requireAuth, (req,res) => {
  const matchId=Number((req.body||{}).matchId), stake=Number((req.body||{}).stake), selection=String((req.body||{}).selection||"");
  if (!Number.isSafeInteger(stake) || stake<100 || stake>10000) return res.status(400).json({error:"베팅 포인트는 100~10,000P로 입력해 주세요."});
  if (!["home","draw","away"].includes(selection)) return res.status(400).json({error:"선택한 결과가 올바르지 않습니다."});
  const match=db.prepare("SELECT * FROM moa_bet_matches WHERE id=? AND status='open'").get(matchId);
  if (!match) return res.status(404).json({error:"현재 참여할 수 없는 경기입니다."});
  if (selection==="draw" && match.draw_odds<=0) return res.status(400).json({error:"이 경기에서는 무승부를 선택할 수 없습니다."});
  ensureMoaWallet(req.session.user.id);
  const wallet=db.prepare("SELECT balance FROM moa_wallets WHERE user_id=?").get(req.session.user.id);
  if (wallet.balance<stake) return res.status(400).json({error:"보유 포인트가 부족합니다."});
  const odds=selection==="home"?match.home_odds:selection==="draw"?match.draw_odds:match.away_odds;
  const payout=Math.floor(stake*odds);
  db.transaction(()=>{
    db.prepare("UPDATE moa_wallets SET balance=balance-? WHERE user_id=?").run(stake,req.session.user.id);
    db.prepare("INSERT INTO moa_bets(user_id,match_id,selection,stake,odds,potential_payout) VALUES (?,?,?,?,?,?)").run(req.session.user.id,matchId,selection,stake,odds,payout);
  })();
  res.status(201).json({ok:true,balance:wallet.balance-stake,potentialPayout:payout});
});

app.get("/api/me", (req,res) => res.json({user:req.session.user || null}));

app.post("/api/register", async (req,res) => {
  const {username,password,nickname} = req.body || {};
  const id = typeof username === "string" ? username.trim().toLowerCase() : "";
  if (!/^[a-z0-9_]{4,20}$/.test(id)) return res.status(400).json({error:"아이디는 영문 소문자, 숫자, 밑줄(_)로 4~20자 입력하세요."});
  if (typeof password !== "string" || password.length < 8) return res.status(400).json({error:"비밀번호는 8자 이상이어야 합니다."});
  if (typeof nickname !== "string" || nickname.trim().length < 2 || nickname.trim().length > 20) return res.status(400).json({error:"닉네임은 2~20자로 입력하세요."});
  try {
    const hash = await bcrypt.hash(password, 12);
    const legacyEmail = id + "@users.moa.local";
    const result = db.prepare("INSERT INTO users (email,username,password_hash,nickname) VALUES (?,?,?,?)").run(legacyEmail,id,hash,nickname.trim());
    const user = cleanUser(db.prepare("SELECT id,email,username,nickname FROM users WHERE id=?").get(result.lastInsertRowid));
    req.session.user = user;
    res.status(201).json({user});
  } catch (e) {
    if (String(e.code).includes("SQLITE_CONSTRAINT")) return res.status(409).json({error:"이미 사용 중인 아이디입니다."});
    res.status(500).json({error:"회원가입 중 오류가 발생했습니다."});
  }
});

app.post("/api/login", async (req,res) => {
  const {username,password} = req.body || {};
  if (typeof username !== "string" || typeof password !== "string") return res.status(400).json({error:"아이디와 비밀번호를 입력하세요."});
  const id = username.trim().toLowerCase();
  const user = db.prepare("SELECT * FROM users WHERE username=? OR (username IS NULL AND email=?)").get(id,id);
  if (!user || !(await bcrypt.compare(password,user.password_hash))) return res.status(401).json({error:"아이디 또는 비밀번호가 올바르지 않습니다."});
  req.session.user = cleanUser(user);
  res.json({user:req.session.user});
});
app.post("/api/logout", (req,res) => req.session.destroy(err => {
  if (err) return res.status(500).json({error:"로그아웃에 실패했습니다."});
  res.clearCookie("connect.sid"); res.json({ok:true});
}));

app.get("/api/products", (req,res) => {
  const {category,search} = req.query;
  let sql = `SELECT p.id,p.name,p.price,p.category,p.description,p.emoji,p.location,p.image_data,p.created_at,
    u.nickname AS seller,
    COALESCE(up.neighborhood, p.location) AS seller_neighborhood,
    CASE WHEN ? IS NOT NULL AND EXISTS(SELECT 1 FROM favorites f WHERE f.user_id=? AND f.product_id=p.id) THEN 1 ELSE 0 END AS is_favorite
    FROM products p LEFT JOIN users u ON u.id=p.seller_id
    LEFT JOIN user_profiles up ON up.user_id=u.id WHERE 1=1`;
  const params = [req.session.user ? req.session.user.id : null, req.session.user ? req.session.user.id : null];
  if (category && category !== "전체") { sql += " AND p.category=?"; params.push(category); }
  if (search) { sql += " AND (p.name LIKE ? OR p.description LIKE ? OR p.location LIKE ?)"; const q=`%${String(search).slice(0,80)}%`; params.push(q,q,q); }
  sql += " ORDER BY p.id DESC LIMIT 100";
  res.json({products:db.prepare(sql).all(...params)});
});
app.post("/api/products", requireAuth, (req,res) => {
  const {name,price,category,description,emoji,location,imageData} = req.body || {};
  const allowed = ["디지털","패션","라이프","취미"];
  if (typeof name !== "string" || name.trim().length < 2 || name.trim().length > 60) return res.status(400).json({error:"상품명은 2~60자로 입력하세요."});
  if (!Number.isInteger(Number(price)) || Number(price) < 0 || Number(price) > 100000000) return res.status(400).json({error:"가격을 확인하세요."});
  if (!allowed.includes(category)) return res.status(400).json({error:"카테고리를 선택하세요."});
  if (imageData && (typeof imageData !== "string" || !/^data:image\/(jpeg|png|webp);base64,/.test(imageData) || imageData.length > 5_500_000)) return res.status(400).json({error:"사진은 JPG, PNG, WEBP 형식으로 4MB 이하만 등록할 수 있습니다."});
  const result = db.prepare("INSERT INTO products (name,price,category,description,emoji,location,image_data,seller_id) VALUES (?,?,?,?,?,?,?,?)")
    .run(name.trim(),Number(price),category,String(description||"").slice(0,1000),String(emoji||"📦").slice(0,8),String(location||"지역 미설정").slice(0,50),imageData||null,req.session.user.id);
  res.status(201).json({product:db.prepare("SELECT * FROM products WHERE id=?").get(result.lastInsertRowid)});
});
app.delete("/api/products/:id", requireAuth, (req,res) => {
  const p = db.prepare("SELECT seller_id FROM products WHERE id=?").get(Number(req.params.id));
  if (!p) return res.status(404).json({error:"상품을 찾을 수 없습니다."});
  if (p.seller_id !== req.session.user.id) return res.status(403).json({error:"본인이 등록한 상품만 삭제할 수 있습니다."});
  db.prepare("DELETE FROM products WHERE id=?").run(Number(req.params.id));
  res.json({ok:true});
});


app.get("/api/profile", requireAuth, (req,res) => {
  const profile = db.prepare("SELECT neighborhood FROM user_profiles WHERE user_id=?").get(req.session.user.id);
  res.json({neighborhood:profile ? profile.neighborhood : "동네 미설정"});
});
app.put("/api/profile", requireAuth, (req,res) => {
  const neighborhood = String((req.body || {}).neighborhood || "").trim();
  if (neighborhood.length < 2 || neighborhood.length > 30) return res.status(400).json({error:"동네 이름은 2~30자로 입력하세요."});
  db.prepare("INSERT INTO user_profiles (user_id,neighborhood) VALUES (?,?) ON CONFLICT(user_id) DO UPDATE SET neighborhood=excluded.neighborhood")
    .run(req.session.user.id, neighborhood);
  res.json({neighborhood});
});
app.post("/api/products/:id/favorite", requireAuth, (req,res) => {
  const id = Number(req.params.id);
  const exists = db.prepare("SELECT id FROM products WHERE id=?").get(id);
  if (!exists) return res.status(404).json({error:"상품을 찾을 수 없습니다."});
  const found = db.prepare("SELECT 1 FROM favorites WHERE user_id=? AND product_id=?").get(req.session.user.id,id);
  if (found) db.prepare("DELETE FROM favorites WHERE user_id=? AND product_id=?").run(req.session.user.id,id);
  else db.prepare("INSERT OR IGNORE INTO favorites (user_id,product_id) VALUES (?,?)").run(req.session.user.id,id);
  res.json({favorited:!found});
});
app.get("/api/favorites", requireAuth, (req,res) => {
  const products = db.prepare(`SELECT p.id,p.name,p.price,p.category,p.description,p.emoji,p.location,p.image_data,p.created_at,u.nickname AS seller
    FROM favorites f JOIN products p ON p.id=f.product_id LEFT JOIN users u ON u.id=p.seller_id
    WHERE f.user_id=? ORDER BY f.created_at DESC`).all(req.session.user.id);
  res.json({products});
});


// 위치 좌표를 동네 이름으로 변환합니다(OpenStreetMap Nominatim).
app.get("/api/location/reverse", async (req,res) => {
  const lat=Number(req.query.lat), lon=Number(req.query.lon);
  if (!Number.isFinite(lat)||!Number.isFinite(lon)||Math.abs(lat)>90||Math.abs(lon)>180) return res.status(400).json({error:"위치 좌표가 올바르지 않습니다."});
  try {
    const r=await fetch(`https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=${lat}&lon=${lon}&zoom=14&addressdetails=1`,{headers:{"User-Agent":"MoaMarket/1.0 (neighborhood lookup)","Accept-Language":"ko"}});
    if(!r.ok) throw new Error("geocoder unavailable");
    const d=await r.json(), a=d.address||{};
    const neighborhood=a.neighbourhood||a.suburb||a.quarter||a.city_district||a.town||a.city||a.county;
    if(!neighborhood) return res.status(404).json({error:"현재 위치의 동네 이름을 찾지 못했습니다. 직접 입력해 주세요."});
    res.json({neighborhood:[a.city||a.town||a.province,a.city_district,a.suburb||a.neighbourhood].filter(Boolean).filter((v,i,x)=>x.indexOf(v)===i).slice(-2).join(" ")||neighborhood});
  } catch(e) { res.status(503).json({error:"위치 주소 변환이 잠시 원활하지 않습니다. 동네를 직접 입력해 주세요."}); }
});

app.get("/api/conversations", requireAuth, (req,res) => {
  const rows=db.prepare(`SELECT c.id,c.product_id,p.name AS product_name,p.image_data,
    CASE WHEN c.buyer_id=? THEN su.nickname ELSE bu.nickname END AS other_nickname,
    (SELECT body FROM messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_message,
    (SELECT created_at FROM messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_at
    FROM conversations c JOIN products p ON p.id=c.product_id
    JOIN users bu ON bu.id=c.buyer_id JOIN users su ON su.id=c.seller_id
    WHERE c.buyer_id=? OR c.seller_id=? ORDER BY COALESCE((SELECT created_at FROM messages m2 WHERE m2.conversation_id=c.id ORDER BY m2.id DESC LIMIT 1),c.created_at) DESC`).all(req.session.user.id,req.session.user.id,req.session.user.id);
  res.json({conversations:rows});
});
app.post("/api/conversations", requireAuth, (req,res) => {
  const productId=Number((req.body||{}).productId);
  const product=db.prepare("SELECT id,seller_id FROM products WHERE id=?").get(productId);
  if(!product||!product.seller_id) return res.status(404).json({error:"판매자를 찾을 수 없는 상품입니다."});
  if(product.seller_id===req.session.user.id) return res.status(400).json({error:"내 상품에는 채팅을 시작할 수 없습니다."});
  db.prepare("INSERT OR IGNORE INTO conversations(product_id,buyer_id,seller_id) VALUES (?,?,?)").run(productId,req.session.user.id,product.seller_id);
  const c=db.prepare("SELECT id FROM conversations WHERE product_id=? AND buyer_id=?").get(productId,req.session.user.id);
  res.status(201).json({conversationId:c.id});
});
app.get("/api/conversations/:id/messages", requireAuth, (req,res) => {
  const id=Number(req.params.id), c=db.prepare("SELECT * FROM conversations WHERE id=? AND (buyer_id=? OR seller_id=?)").get(id,req.session.user.id,req.session.user.id);
  if(!c) return res.status(404).json({error:"대화방을 찾을 수 없습니다."});
  const messages=db.prepare("SELECT m.id,m.body,m.created_at,m.sender_id,u.nickname AS sender FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.conversation_id=? ORDER BY m.id ASC LIMIT 300").all(id);
  res.json({messages});
});
app.post("/api/conversations/:id/messages", requireAuth, (req,res) => {
  const id=Number(req.params.id), c=db.prepare("SELECT id FROM conversations WHERE id=? AND (buyer_id=? OR seller_id=?)").get(id,req.session.user.id,req.session.user.id);
  if(!c) return res.status(404).json({error:"대화방을 찾을 수 없습니다."});
  const body=String((req.body||{}).body||"").trim();
  if(!body||body.length>2000) return res.status(400).json({error:"메시지는 1~2,000자로 입력하세요."});
  const result=db.prepare("INSERT INTO messages(conversation_id,sender_id,body) VALUES (?,?,?)").run(id,req.session.user.id,body);
  res.status(201).json({message:db.prepare("SELECT id,body,created_at,sender_id FROM messages WHERE id=?").get(result.lastInsertRowid)});
});


app.get("/api/dm/users", requireAuth, (req,res) => {
  const q=String(req.query.q||"").trim().toLowerCase();
  if(q.length<2) return res.json({users:[]});
  const users=db.prepare("SELECT id,username,nickname FROM users WHERE id<>? AND (username LIKE ? OR nickname LIKE ?) ORDER BY nickname LIMIT 20")
    .all(req.session.user.id, "%"+q+"%", "%"+q+"%");
  res.json({users});
});
app.get("/api/dm/conversations", requireAuth, (req,res) => {
  const me=req.session.user.id;
  const rows=db.prepare(`SELECT c.id,
    CASE WHEN c.user_a=? THEN ub.id ELSE ua.id END AS other_id,
    CASE WHEN c.user_a=? THEN ub.username ELSE ua.username END AS other_username,
    CASE WHEN c.user_a=? THEN ub.nickname ELSE ua.nickname END AS other_nickname,
    (SELECT body FROM dm_messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_message,
    (SELECT created_at FROM dm_messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_at
    FROM dm_conversations c JOIN users ua ON ua.id=c.user_a JOIN users ub ON ub.id=c.user_b
    WHERE c.user_a=? OR c.user_b=?
    ORDER BY COALESCE((SELECT id FROM dm_messages m2 WHERE m2.conversation_id=c.id ORDER BY m2.id DESC LIMIT 1),c.id) DESC`)
    .all(me,me,me,me,me);
  res.json({conversations:rows});
});
app.post("/api/dm/conversations", requireAuth, (req,res) => {
  const username=String((req.body||{}).username||"").trim().toLowerCase();
  const other=db.prepare("SELECT id FROM users WHERE username=?").get(username);
  if(!other) return res.status(404).json({error:"해당 아이디의 사용자를 찾을 수 없습니다."});
  if(other.id===req.session.user.id) return res.status(400).json({error:"자기 자신과는 대화할 수 없습니다."});
  const a=Math.min(other.id,req.session.user.id), b=Math.max(other.id,req.session.user.id);
  db.prepare("INSERT OR IGNORE INTO dm_conversations(user_a,user_b) VALUES (?,?)").run(a,b);
  const row=db.prepare("SELECT id FROM dm_conversations WHERE user_a=? AND user_b=?").get(a,b);
  res.status(201).json({conversationId:row.id});
});
app.get("/api/dm/conversations/:id/messages", requireAuth, (req,res) => {
  const id=Number(req.params.id), me=req.session.user.id;
  const c=db.prepare("SELECT id FROM dm_conversations WHERE id=? AND (user_a=? OR user_b=?)").get(id,me,me);
  if(!c) return res.status(404).json({error:"대화방을 찾을 수 없습니다."});
  const messages=db.prepare("SELECT m.id,m.body,m.created_at,m.sender_id,u.nickname AS sender FROM dm_messages m JOIN users u ON u.id=m.sender_id WHERE m.conversation_id=? ORDER BY m.id DESC LIMIT 300").all(id).reverse();
  res.json({messages});
});
app.post("/api/dm/conversations/:id/messages", requireAuth, (req,res) => {
  const id=Number(req.params.id), me=req.session.user.id;
  const c=db.prepare("SELECT id FROM dm_conversations WHERE id=? AND (user_a=? OR user_b=?)").get(id,me,me);
  if(!c) return res.status(404).json({error:"대화방을 찾을 수 없습니다."});
  const body=String((req.body||{}).body||"").trim();
  if(!body||body.length>2000) return res.status(400).json({error:"메시지는 1~2,000자로 입력하세요."});
  const result=db.prepare("INSERT INTO dm_messages(conversation_id,sender_id,body) VALUES (?,?,?)").run(id,me,body);
  res.status(201).json({message:db.prepare("SELECT id,body,created_at,sender_id FROM dm_messages WHERE id=?").get(result.lastInsertRowid)});
});

app.get("*", (req,res) => res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT, () => console.log(`모아마켓 서버 실행 중: http://localhost:${PORT}`));
