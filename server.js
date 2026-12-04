const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const path = require("path");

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
const count = db.prepare("SELECT COUNT(*) AS n FROM products").get().n;
if (count === 0) {
  const insert = db.prepare("INSERT INTO products (name,price,category,description,emoji,location) VALUES (?,?,?,?,?,?)");
  const demo = [
    ["무선 헤드폰",85000,"디지털","깨끗하게 사용한 무선 헤드폰입니다.","🎧","서울 마포구"],
    ["미니멀 데일리 백",32000,"패션","데일리로 들기 좋은 가방입니다.","👜","서울 성동구"],
    ["감성 테이블 램프",24000,"라이프","작은 공간에 잘 어울리는 조명입니다.","💡","서울 영등포구"],
    ["필름 카메라",68000,"취미","작동 확인한 필름 카메라입니다.","📷","서울 용산구"],
    ["태블릿 키보드",45000,"디지털","사용감 적은 키보드입니다.","⌨️","서울 강남구"],
    ["캔버스 스니커즈",29000,"패션","상태 좋은 스니커즈입니다.","👟","서울 광진구"],
    ["세라믹 머그 세트",18000,"라이프","머그컵 2개 세트입니다.","☕","서울 종로구"],
    ["블루투스 스피커",39000,"디지털","휴대하기 좋은 스피커입니다.","🔊","서울 서초구"]
  ];
  const tx = db.transaction(rows => rows.forEach(row => insert.run(...row)));
  tx(demo);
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

const cleanUser = u => ({ id: u.id, email: u.email, nickname: u.nickname });
const requireAuth = (req,res,next) => req.session.user ? next() : res.status(401).json({error:"로그인이 필요합니다."});

app.get("/api/health", (req,res) => res.json({ok:true, service:"moa-market"}));
app.get("/api/me", (req,res) => res.json({user:req.session.user || null}));

app.post("/api/register", async (req,res) => {
  const {email,password,nickname} = req.body || {};
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({error:"올바른 이메일을 입력하세요."});
  if (typeof password !== "string" || password.length < 8) return res.status(400).json({error:"비밀번호는 8자 이상이어야 합니다."});
  if (typeof nickname !== "string" || nickname.trim().length < 2 || nickname.trim().length > 20) return res.status(400).json({error:"닉네임은 2~20자로 입력하세요."});
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare("INSERT INTO users (email,password_hash,nickname) VALUES (?,?,?)").run(email.toLowerCase().trim(),hash,nickname.trim());
    const user = cleanUser(db.prepare("SELECT id,email,nickname FROM users WHERE id=?").get(result.lastInsertRowid));
    req.session.user = user;
    res.status(201).json({user});
  } catch (e) {
    if (String(e.code).includes("SQLITE_CONSTRAINT")) return res.status(409).json({error:"이미 가입된 이메일입니다."});
    res.status(500).json({error:"회원가입 중 오류가 발생했습니다."});
  }
});

app.post("/api/login", async (req,res) => {
  const {email,password} = req.body || {};
  if (typeof email !== "string" || typeof password !== "string") return res.status(400).json({error:"이메일과 비밀번호를 입력하세요."});
  const user = db.prepare("SELECT * FROM users WHERE email=?").get(email.toLowerCase().trim());
  if (!user || !(await bcrypt.compare(password,user.password_hash))) return res.status(401).json({error:"이메일 또는 비밀번호가 올바르지 않습니다."});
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
  if (imageData && (typeof imageData !== "string" || !/^data:image\\/(jpeg|png|webp);base64,/.test(imageData) || imageData.length > 5_500_000)) return res.status(400).json({error:"사진은 JPG, PNG, WEBP 형식으로 4MB 이하만 등록할 수 있습니다."});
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
  } catch(e) { res.status(503).json({error:"위치 주소 변환이 잠시 unavailable합니다. 동네를 직접 입력해 주세요."}); }
});

app.get("/api/conversations", requireAuth, (req,res) => {
  const rows=db.prepare(`SELECT c.id,c.product_id,p.name AS product_name,p.image_data,
    CASE WHEN c.buyer_id=? THEN su.nickname ELSE bu.nickname END AS other_nickname,
    (SELECT body FROM messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_message,
    (SELECT created_at FROM messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_at
    FROM conversations c JOIN products p ON p.id=c.product_id
    JOIN users bu ON bu.id=c.buyer_id JOIN users su ON su.id=c.seller_id
    WHERE c.buyer_id=? OR c.seller_id=? ORDER BY COALESCE(last_at,c.created_at) DESC`).all(req.session.user.id,req.session.user.id,req.session.user.id);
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

app.get("*", (req,res) => res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT, () => console.log(`모아마켓 서버 실행 중: http://localhost:${PORT}`));
