// server.js (Node.js Express 서버 코드)

const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const multer = require('multer'); 
const fs = require('fs');         

const app = express();
const PORT = 3000;
const SECRET_KEY = 'YOUR_SUPER_SECRET_KEY'; // ⚠️ 실제 사용 시 복잡하게 변경해야 함

// 미들웨어 설정
app.use(cors()); 
app.use(express.json()); 
app.use('/uploads', express.static('uploads')); // 정적 파일 서비스 (이미지)


// =========================================================
// 1. DB 연결 및 초기화 (개선된 비동기 처리)
// =========================================================

const db = new sqlite3.Database('./game_data.db', (err) => {
    if (err) {
        console.error('❌ 데이터베이스 연결 실패:', err.message);
        process.exit(1); // 연결 실패 시 서버 종료
    } else {
        console.log('✅ SQLite 데이터베이스 연결 성공');
        initializeDatabase();
    }
});

// 테이블 생성 함수 (서버 시작 시 한 번 호출)
function initializeDatabase() {
    // users 테이블 생성
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        username TEXT NOT NULL,
        hashed_password TEXT,
        is_guest INTEGER DEFAULT 0
    )`, (err) => {
        if (err) console.error('❌ Users 테이블 생성 실패:', err.message);
    });
    
    // characters 테이블 생성
    db.run(`CREATE TABLE IF NOT EXISTS characters (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        stats TEXT NOT NULL,
        skills TEXT,
        description TEXT,
        image_url TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )`, (err) => {
        if (err) console.error('❌ Characters 테이블 생성 실패:', err.message);
        
        // 테이블 생성이 완료된 후에 서버 시작
        app.listen(PORT, () => {
            console.log(`🚀 서버가 http://localhost:${PORT} 에서 실행 중입니다.`);
        });
    });
}


// =========================================================
// 2. JWT 인증 미들웨어 및 Multer 설정
// =========================================================

const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; 

    if (token == null) return res.sendStatus(401); 

    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) return res.sendStatus(403); 
        req.user = user; 
        next();
    });
};

// 파일 업로드 설정
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        const uploadPath = './uploads/characters'; 
        if (!fs.existsSync(uploadPath)) {
            fs.mkdirSync(uploadPath, { recursive: true });
        }
        cb(null, uploadPath);
    },
    filename: (req, file, cb) => {
        const ext = file.originalname.split('.').pop();
        const uniqueSuffix = Date.now() + '-' + Math.random().toString(36).substring(2, 8);
        cb(null, `char-${uniqueSuffix}.${ext}`);
    }
});
const upload = multer({ 
    storage: storage,
    limits: { fileSize: 5 * 1024 * 1024 } 
});


// =========================================================
// 3. API 엔드포인트 구현
// =========================================================

// A. 회원가입
app.post('/api/signup', async (req, res) => {
    const { email, username, password } = req.body;
    if (!email || !username || !password) return res.status(400).send({ message: '모든 필드를 채워야 합니다.' });

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        
        // 💡 [개선] 에러 로깅 강화
        db.run('INSERT INTO users (email, username, hashed_password) VALUES (?, ?, ?)', 
            [email, username, hashedPassword], function (err) {
            
            if (err) {
                console.error('❌ DB INSERT 실패 오류:', err.message, '데이터:', {email, username}); 
                
                if (err.message.includes('UNIQUE constraint failed')) {
                    return res.status(409).send({ message: '이미 존재하는 이메일입니다.' });
                }
                return res.status(500).send({ message: 'DB 저장 중 서버 오류' });
            }
            
            console.log(`✅ 회원가입 성공: ID ${this.lastID}`);
            res.status(201).send({ message: '회원가입 성공', userId: this.lastID });
        });
    } catch (error) {
        console.error('비밀번호 해싱 오류:', error);
        res.status(500).send({ message: '비밀번호 해싱 오류' });
    }
});

// B. 일반 로그인
app.post('/api/login', (req, res) => {
    const { email, password } = req.body;
    db.get('SELECT * FROM users WHERE email = ? AND is_guest = 0', [email], async (err, user) => {
        if (err) return res.status(500).send({ message: '서버 오류' });
        
        if (!user) {
            console.log(`❌ 로그인 실패: 사용자 [${email}]를 찾을 수 없습니다.`);
            return res.status(401).send({ message: '이메일 또는 비밀번호가 올바르지 않습니다.' });
        }

        try {
            // 💡 [개선] bcrypt.compare 전에 user.hashed_password가 null인지 체크하는 것이 좋습니다.
            if (!user.hashed_password) {
                 console.log(`❌ 로그인 실패: 사용자 [${email}]의 비밀번호가 설정되지 않았습니다.`);
                 return res.status(401).send({ message: '이메일 또는 비밀번호가 올바르지 않습니다.' });
            }

            const isMatch = await bcrypt.compare(password, user.hashed_password);
            
            if (isMatch) {
                const token = jwt.sign({ id: user.id, username: user.username }, SECRET_KEY, { expiresIn: '1h' });
                console.log(`✅ 로그인 성공: 사용자 ID: ${user.id}, 유저명: ${user.username}`);
                res.send({ message: '로그인 성공', token, username: user.username });
            } else {
                console.log(`❌ 로그인 실패: 비밀번호 불일치.`);
                res.status(401).send({ message: '이메일 또는 비밀번호가 올바르지 않습니다.' });
            }
        } catch (error) {
            console.error('❌ 로그인 인증 오류:', error);
            res.status(500).send({ message: '인증 오류' });
        }
    });
});

// C. 게스트 로그인
app.post('/api/guest', (req, res) => {
    const { username } = req.body; 
    const guestEmail = `guest_${Date.now()}@temp.com`;
    
    db.run('INSERT INTO users (email, username, is_guest) VALUES (?, ?, 1)', 
        [guestEmail, username], function (err) {
        if (err) {
             console.error('❌ 게스트 계정 생성 실패:', err);
             return res.status(500).send({ message: '게스트 계정 생성 실패' });
        }
        
        const guestId = this.lastID;
        const token = jwt.sign({ id: guestId, username: username, isGuest: true }, SECRET_KEY, { expiresIn: '1h' });
        
        res.send({ message: '게스트 로그인 성공', token, username: username, guestId });
    });
});

// D. 캐릭터 저장 (로그인 필요)
app.post('/api/characters', authenticateToken, upload.single('image'), (req, res) => {
    if (!req.file) {
        return res.status(400).send({ message: '캐릭터 이미지 파일이 누락되었습니다.' });
    }

    let imageUrl = req.file.path;

    try {
        const charData = JSON.parse(req.body.data); 
        
        const userId = req.user.id; 
        const name = charData.name;
        const stats = charData.stats;
        const skills = charData.skills;
        const description = charData.description || '';

        if (!name || !stats) {
            fs.unlinkSync(imageUrl); 
            return res.status(400).send({ message: '캐릭터 이름과 스탯은 필수입니다.' });
        }

        db.run('INSERT INTO characters (user_id, name, stats, skills, description, image_url) VALUES (?, ?, ?, ?, ?, ?)', 
            [userId, name, JSON.stringify(stats), JSON.stringify(skills), description, imageUrl], 
            function (err) {
            if (err) {
                console.error('❌ 캐릭터 DB 저장 실패:', err);
                fs.unlinkSync(imageUrl); 
                return res.status(500).send({ message: '캐릭터 저장 실패' });
            }
            console.log(`✅ 캐릭터 저장 성공: ID ${this.lastID}`);
            res.status(201).send({ message: '캐릭터 저장 성공', charId: this.lastID, imageUrl: imageUrl });
        });
        
    } catch (error) {
        console.error("❌ 캐릭터 데이터 처리 중 오류 발생:", error);
        if (fs.existsSync(imageUrl)) {
            fs.unlinkSync(imageUrl); // 데이터 파싱 오류 시 파일 삭제
        }
        res.status(500).send({ message: '캐릭터 데이터 처리 중 오류 발생' });
    }
});

// E. 갤러리 데이터 조회
app.get('/api/gallery', (req, res) => {
    const query = `
        SELECT c.name AS char_name, u.username, c.description, c.stats, c.skills, c.image_url
        FROM characters c
        JOIN users u ON c.user_id = u.id
        ORDER BY c.id DESC
    `;
    
    db.all(query, [], (err, rows) => {
        if (err) return res.status(500).send({ message: '갤러리 데이터 조회 실패' });

        const characters = rows.map(row => {
            let finalImageUrl = row.image_url;
            
            if (finalImageUrl && !finalImageUrl.startsWith('http')) {
                finalImageUrl = `http://localhost:${PORT}/${finalImageUrl.replace('./', '')}`;
            }

            return {
                ...row,
                stats: JSON.parse(row.stats),
                skills: JSON.parse(row.skills),
                image_url: finalImageUrl
            }
        });

        res.send(characters);
    });
});

// ⚠️ 서버 시작 코드는 initializeDatabase 함수 내부로 이동했습니다.