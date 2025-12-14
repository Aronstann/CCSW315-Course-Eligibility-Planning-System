const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const path = require('path');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt'); // Standard, secure password hashing

// --- Configuration ---
const app = express();
const PORT = 8080; // <<< --- CHANGED PORT TO 8080 ---
const SECRET_KEY = process.env.SECRET_KEY || 'your-secret-key-change-in-production';
const DB_PATH = 'course_planning.db';
const TOKEN_EXPIRATION = '7d';

// --- Middleware ---
app.use(cors());
app.use(express.json()); // Body parser for JSON requests

// Serve static files (login.html, index.html)
app.use(express.static(path.join(__dirname, '/')));

// --- Database Setup ---
const db = new sqlite3.Database(DB_PATH, (err) => {
    if (err) {
        console.error('Database connection error:', err.message);
    } else {
        console.log('Connected to the SQLite database.');
        initializeDb();
    }
});

function initializeDb() {
    // Users table
    db.run(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    `, (err) => {
        if (err) console.error('Error creating users table:', err.message);
    });

    // User completed courses table
    db.run(`
        CREATE TABLE IF NOT EXISTS user_courses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            course_code TEXT NOT NULL,
            grade TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id),
            UNIQUE(user_id, course_code)
        )
    `, (err) => {
        if (err) console.error('Error creating user_courses table:', err.message);
    });

    console.log("Database schema initialized.");
}

// --- Utility Functions ---

/**
 * Middleware to verify JWT token and attach user_id to the request
 */
const requireAuth = (req, res, next) => {
    let token = req.headers['authorization'];

    if (!token) {
        return res.status(401).json({ error: 'No token provided' });
    }

    // Extract token if it starts with 'Bearer '
    if (token.startsWith('Bearer ')) {
        token = token.slice(7, token.length);
    }

    try {
        const decoded = jwt.verify(token, SECRET_KEY);
        req.user_id = decoded.user_id;
        next();
    } catch (ex) {
        return res.status(401).json({ error: 'Invalid or expired token' });
    }
};


// --- API Endpoints ---

// 1. POST /api/signup
app.post('/api/signup', async (req, res) => {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
        return res.status(400).json({ error: 'All fields are required' });
    }
    
    if (password.length < 6) {
        return res.status(400).json({ error: 'Password must be at least 6 characters' });
    }

    try {
        // Check if email exists
        const existingUser = await new Promise((resolve, reject) => {
            db.get("SELECT id FROM users WHERE email = ?", [email], (err, row) => {
                if (err) reject(err);
                resolve(row);
            });
        });

        if (existingUser) {
            return res.status(400).json({ error: 'Email already registered' });
        }
        
        // Hash password
        const saltRounds = 10;
        const password_hash = await bcrypt.hash(password, saltRounds);

        // Insert new user
        const result = await new Promise((resolve, reject) => {
            db.run("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)", 
                   [name, email, password_hash], 
                   function(err) {
                        if (err) reject(err);
                        resolve(this.lastID);
                    });
        });
        
        const user_id = result;
        const token = jwt.sign({ user_id, email }, SECRET_KEY, { expiresIn: TOKEN_EXPIRATION });

        res.status(201).json({
            message: 'User created successfully',
            token,
            user: { id: user_id, name, email }
        });

    } catch (err) {
        console.error('Signup error:', err.message);
        res.status(500).json({ error: 'Internal server error during signup' });
    }
});

// 2. POST /api/login
app.post('/api/login', async (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required' });
    }

    try {
        // Find user by email
        const user = await new Promise((resolve, reject) => {
            db.get("SELECT id, name, email, password_hash FROM users WHERE email = ?", [email], (err, row) => {
                if (err) reject(err);
                resolve(row);
            });
        });

        if (!user) {
            return res.status(401).json({ error: 'Invalid email or password' });
        }

        // Compare password with hash
        const isMatch = await bcrypt.compare(password, user.password_hash);
        
        if (!isMatch) {
            return res.status(401).json({ error: 'Invalid email or password' });
        }

        const token = jwt.sign({ user_id: user.id, email: user.email }, SECRET_KEY, { expiresIn: TOKEN_EXPIRATION });

        res.status(200).json({
            message: 'Login successful',
            token,
            user: { id: user.id, name: user.name, email: user.email }
        });

    } catch (err) {
        console.error('Login error:', err.message);
        res.status(500).json({ error: 'Internal server error during login' });
    }
});

// 3. GET /api/user/courses
app.get('/api/user/courses', requireAuth, async (req, res) => {
    const user_id = req.user_id;

    try {
        const courses = await new Promise((resolve, reject) => {
            db.all("SELECT course_code, grade FROM user_courses WHERE user_id = ?", [user_id], (err, rows) => {
                if (err) reject(err);
                resolve(rows);
            });
        });

        const course_list = courses.map(row => ({
            code: row.course_code,
            grade: row.grade
        }));

        res.status(200).json({ courses: course_list });
    } catch (err) {
        console.error('Get courses error:', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

// 4. POST /api/user/courses
app.post('/api/user/courses', requireAuth, async (req, res) => {
    const user_id = req.user_id;
    const courses = req.body.courses || [];

    // Begin a transaction
    db.serialize(() => {
        db.run('BEGIN TRANSACTION;');

        // Delete existing courses
        db.run("DELETE FROM user_courses WHERE user_id = ?", [user_id], (err) => {
            if (err) {
                db.run('ROLLBACK;');
                return res.status(500).json({ error: 'Failed to clear old courses' });
            }

            // Prepare for new insertions
            const stmt = db.prepare("INSERT INTO user_courses (user_id, course_code, grade) VALUES (?, ?, ?)");
            let hasError = false;

            for (const course of courses) {
                stmt.run(user_id, course.code, course.grade, (err) => {
                    if (err) {
                        hasError = true;
                        console.error('Insertion error:', err.message);
                    }
                });
            }

            stmt.finalize(() => {
                if (hasError) {
                    db.run('ROLLBACK;');
                    return res.status(500).json({ error: 'Failed to save new courses' });
                }
                
                db.run('COMMIT;', (err) => {
                    if (err) {
                        console.error('Commit error:', err.message);
                        return res.status(500).json({ error: 'Failed to commit changes' });
                    }
                    res.status(200).json({ message: 'Courses saved successfully' });
                });
            });
        });
    });
});

// 5. GET /api/verify
app.get('/api/verify', (req, res) => {
    let token = req.headers['authorization'];
    
    if (!token) {
        return res.status(401).json({ valid: false });
    }
    
    if (token.startsWith('Bearer ')) {
        token = token.slice(7, token.length);
    }
    
    try {
        const payload = jwt.verify(token, SECRET_KEY);
        return res.status(200).json({ valid: true, user_id: payload.user_id });
    } catch (e) {
        return res.status(401).json({ valid: false });
    }
});


// --- Start Server ---
app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server is running on http://localhost:${PORT}`);
    console.log('Access the application at http://localhost:8080/login.html'); // <<< --- CHANGED PORT TO 8080 ---
});