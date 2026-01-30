const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const {body, validationResult} = require('express-validator');
const xss = require('xss');
const rateLimit = require('express-rate-limit');

const {executeQuery, executeTransaction} = require('../config/database');
const {auditLogger} = require('../utils/logger');
const {
    generateAccessToken,
    generateRefreshToken,
    verifyRefreshToken,
    blacklistToken
} = require('../utils/auth');
const {getClientIP, sanitizeInput} = require('../utils/security');

const router = express.Router();

const registerValidation = [
    body('username')
        .trim()
        .isLength({min: 3, max: 50})
        .matches(/^[a-zA-Z0-9_]+$/)
        .withMessage('Username debe tener 3-50 caracteres alfanuméricos')
        .custom(async (value) => {
            const result = await executeQuery('SELECT id FROM users WHERE username = $1', [value]);
            if (result.rows.length > 0) {
                throw new Error('Username ya está en uso');
            }
            return true;
        }),

    body('email')
        .trim()
        .isEmail()
        .normalizeEmail()
        .isLength({max: 255})
        .withMessage('Email debe ser válido y menor a 255 caracteres')
        .custom(async (value) => {
            const result = await executeQuery('SELECT id FROM users WHERE email = $1', [value]);
            if (result.rows.length > 0) {
                throw new Error('Email ya está registrado');
            }
            return true;
        }),

    body('password')
        .isLength({min: 8, max: 128})
        .withMessage('Password debe tener entre 8 y 128 caracteres')
        .matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/)
        .withMessage('Password debe contener: mayúscula, minúscula, número y símbolo especial'),
];

const loginValidation = [
    body('email')
        .trim()
        .isEmail()
        .normalizeEmail()
        .withMessage('Email debe ser válido'),

    body('password')
        .isLength({min: 1, max: 128})
        .withMessage('Password es requerido')
];

const strictAuthLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 3,
    message: {error: 'Demasiados intentos de autenticación'},
    standardHeaders: true,
    legacyHeaders: false
});

async function logFailedLogin(email, ip, userAgent, reason) {
    try {
        await executeQuery(
            'INSERT INTO failed_login_attempts (email, ip_address, user_agent, reason) VALUES ($1, $2, $3, $4)',
            [email, ip, userAgent, reason]
        );

        // OFUSCAR EMAIL EN LOGS
        auditLogger.warn('Intento de inicio de sesión fallido', {
            email: email ? email.substring(0, 3) + '***' : null,
            ip,
            reason,
            timestamp: new Date().toISOString()
        });
    } catch (error) {
        auditLogger.error('Error al registrar un intento de inicio de sesión fallido', {error: error.message});
    }
}

async function checkAccountLockout(email) {
    const result = await executeQuery(
        'SELECT locked_until, login_attempts FROM users WHERE email = $1',
        [email]
    );

    if (result.rows.length === 0) return {isLocked: false};

    const user = result.rows[0];
    const now = new Date();

    // SI HAY UN LOCKOUT ACTIVO
    if (user.locked_until && new Date(user.locked_until) > now) {
        return {
            isLocked: true,
            lockedUntil: user.locked_until,
            remainingTime: Math.ceil((new Date(user.locked_until) - now) / 1000 / 60)
        };
    }

    return {isLocked: false, attempts: user.login_attempts};
}

async function handleFailedLogin(email) {
    const maxAttempts = 5;
    const lockoutDuration = 15;

    try {
        await executeQuery(`
          UPDATE users 
          SET login_attempts = login_attempts + 1,
              locked_until = CASE 
                WHEN login_attempts + 1 >= $2 THEN CURRENT_TIMESTAMP + INTERVAL '${lockoutDuration} minutes'
                ELSE locked_until
              END
          WHERE email = $1
        `, [email, maxAttempts]);
    } catch (error) {
        auditLogger.error('Error al actualizar intentos de inicio de sesión fallidos', {error: error.message});
    }
}

async function resetLoginAttempts(userId) {
    try {
        await executeQuery(
            'UPDATE users SET login_attempts = 0, locked_until = NULL WHERE id = $1',
            [userId]
        );
    } catch (error) {
        auditLogger.error('Error al restablecer los intentos de inicio de sesión', {error: error.message});
    }
}


router.post('/register', registerValidation, async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({
                error: 'Datos de entrada inválidos',
                details: errors.array()
            });
        }

        const {username, email, password} = req.body;
        const clientIP = getClientIP(req);
        const userAgent = req.get('User-Agent');

        // SANITIZAR ENTRADA (PROTECCIÓN ADICIONAL CONTRA XSS)
        const sanitizedUsername = sanitizeInput(username);
        const sanitizedEmail = sanitizeInput(email);

        // HASH DE LA CONTRASEÑA
        const saltRounds = 12;
        const passwordHash = await bcrypt.hash(password, saltRounds);

        // CREAR USUARIO EN TRANSACCION
        const queries = [
            {
                query: `
                  INSERT INTO users (username, email, password_hash, created_ip, password_changed_at)
                  VALUES ($1, $2, $3, $4, CURRENT_TIMESTAMP)
                  RETURNING id, username, email, role, created_at
                `,
                params: [sanitizedUsername, sanitizedEmail, passwordHash, clientIP]
            },
            {
                query: `
                  INSERT INTO audit_logs (user_id, action, resource_type, ip_address, user_agent, new_values)
                  VALUES ($1, 'USER_REGISTER', 'user', $2, $3, $4)
                `,
                params: [null, clientIP, userAgent, JSON.stringify({
                    username: sanitizedUsername,
                    email: sanitizedEmail
                })]
            }
        ];

        const results = await executeTransaction(queries);
        const newUser = results[0].rows[0];

        auditLogger.info('Usuario registrado exitosamente', {
            userId: newUser.id,
            username: newUser.username,
            ip: clientIP,
            timestamp: new Date().toISOString()
        });

        // GENERAR TOKENS
        const accessToken = generateAccessToken(newUser);
        const refreshToken = await generateRefreshToken(newUser.id, clientIP, userAgent);

        // CONFIGURAR COOKIE SEGURA PARA REFRESH TOKEN
        res.cookie('refreshToken', refreshToken, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'strict',
            maxAge: 7 * 24 * 60 * 60 * 1000
        });

        res.status(201).json({
            message: 'Usuario registrado exitosamente',
            user: {
                id: newUser.id,
                username: newUser.username,
                email: newUser.email,
                role: newUser.role
            },
            accessToken
        });

    } catch (error) {
        auditLogger.error('Error de registro', {
            error: error.message,
            ip: getClientIP(req),
            timestamp: new Date().toISOString()
        });

        if (error.code === '23505') {
            return res.status(409).json({
                error: 'Username o email ya están en uso, restricción única'
            });
        }

        res.status(500).json({
            error: 'Error interno del servidor'
        });
    }
});

router.post('/login', strictAuthLimiter, loginValidation, async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({
                error: 'Datos de entrada inválidos',
                details: errors.array()
            });
        }

        const {email, password} = req.body;
        const clientIP = getClientIP(req);
        const userAgent = req.get('User-Agent');
        const sanitizedEmail = sanitizeInput(email);

        // VERIFICAR BLOQUEO DE CUENTA
        const lockoutCheck = await checkAccountLockout(sanitizedEmail);
        if (lockoutCheck.isLocked) {
            await logFailedLogin(sanitizedEmail, clientIP, userAgent, 'ACCOUNT_LOCKED');
            return res.status(423).json({
                error: 'Cuenta bloqueada temporalmente',
                lockedUntil: lockoutCheck.lockedUntil,
                remainingMinutes: lockoutCheck.remainingTime
            });
        }

        const userResult = await executeQuery(`
              SELECT id, username, email, password_hash, role, is_active, email_verified, 
                     login_attempts, locked_until, last_login
              FROM users 
              WHERE email = $1
            `, [sanitizedEmail]);

        if (userResult.rows.length === 0) {
            await logFailedLogin(sanitizedEmail, clientIP, userAgent, 'USER_NOT_FOUND');
            await handleFailedLogin(sanitizedEmail);
            return res.status(401).json({
                error: 'Credenciales inválidas'
            });
        }

        const user = userResult.rows[0];

        // VERIFICAR SI LA CUENTA ESTA ACTIVA
        if (!user.is_active) {
            await logFailedLogin(sanitizedEmail, clientIP, userAgent, 'ACCOUNT_DISABLED');
            return res.status(401).json({
                error: 'Cuenta deshabilitada'
            });
        }

        // VERIFICAR LA CONTRASEÑA
        const passwordMatch = await bcrypt.compare(password, user.password_hash);
        if (!passwordMatch) {
            await logFailedLogin(sanitizedEmail, clientIP, userAgent, 'INVALID_PASSWORD');
            await handleFailedLogin(sanitizedEmail);
            return res.status(401).json({
                error: 'Credenciales inválidas'
            });
        }

        // SI HAY LOGIN EXITOSO, ENTONCES RESETEAR INTENTOS FALLIDOS
        await resetLoginAttempts(user.id);

        // ACTUALIZAR EL ULTIMO LOGIN
        await executeQuery(`
          UPDATE users 
          SET last_login = CURRENT_TIMESTAMP, last_login_ip = $2
          WHERE id = $1
        `, [user.id, clientIP]);

        // GENERAR TOKENS
        const accessToken = generateAccessToken(user);
        const refreshToken = await generateRefreshToken(user.id, clientIP, userAgent);

        // Log de auditoría de login exitoso
        await executeQuery(`
          INSERT INTO audit_logs (user_id, action, resource_type, ip_address, user_agent)
          VALUES ($1, 'USER_LOGIN', 'user', $2, $3)
        `, [user.id, clientIP, userAgent]);

        auditLogger.info('El usuario ha iniciado sesión correctamente', {
            userId: user.id,
            username: user.username,
            ip: clientIP,
            timestamp: new Date().toISOString()
        });

        // CONFIGURAR COOKIE
        res.cookie('refreshToken', refreshToken, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'strict',
            maxAge: 7 * 24 * 60 * 60 * 1000
        });

        res.json({
            message: 'Login exitoso',
            user: {
                id: user.id,
                username: user.username,
                email: user.email,
                role: user.role,
                lastLogin: user.last_login
            },
            accessToken
        });

    } catch (error) {
        auditLogger.error('Login error', {
            error: error.message,
            ip: getClientIP(req),
            timestamp: new Date().toISOString()
        });

        res.status(500).json({
            error: 'Error interno del servidor'
        });
    }
});

router.post('/refresh', async (req, res) => {
    try {
        const refreshToken = req.cookies.refreshToken;

        if (!refreshToken) {
            return res.status(401).json({
                error: 'Refresh token no encontrado'
            });
        }

        const decoded = await verifyRefreshToken(refreshToken);

        // BUSCAR USUARIO ACTUAL
        const userResult = await executeQuery(`
          SELECT id, username, email, role, is_active 
          FROM users 
          WHERE id = $1 AND is_active = true
        `, [decoded.userId]);

        if (userResult.rows.length === 0) {
            return res.status(401).json({
                error: 'Usuario no válido'
            });
        }

        const user = userResult.rows[0];

        // GENERAR NUEVO ACCESS TOKEN
        const newAccessToken = generateAccessToken(user);

        res.json({
            accessToken: newAccessToken,
            user: {
                id: user.id,
                username: user.username,
                email: user.email,
                role: user.role
            }
        });

    } catch (error) {
        auditLogger.error('Token refresh error', {
            error: error.message,
            ip: getClientIP(req),
            timestamp: new Date().toISOString()
        });

        res.status(401).json({
            error: 'Token inválido o expirado'
        });
    }
});

router.post('/logout', async (req, res) => {
    try {
        const refreshToken = req.cookies.refreshToken;
        const authHeader = req.headers.authorization;
        const accessToken = authHeader && authHeader.split(' ')[1];

        // REVOCAR EL REFRESH TOKEN SI EXISTE
        if (refreshToken) {
            await executeQuery(`
            UPDATE refresh_tokens 
            SET revoked_at = CURRENT_TIMESTAMP 
            WHERE token_hash = $1
          `, [refreshToken]);
        }

        // AGREGAR EL ACCESS TOKEN A BLACKLIST SI EXISTE
        if (accessToken) {
            await blacklistToken(accessToken);
        }

        // LIMPIAR EL COOKIE
        res.clearCookie('refreshToken');

        const clientIP = getClientIP(req);
        auditLogger.info('Usuario desconectado', {
            ip: clientIP,
            timestamp: new Date().toISOString()
        });

        res.json({
            message: 'Logout exitoso'
        });

    } catch (error) {
        auditLogger.error('Logout error', {
            error: error.message,
            ip: getClientIP(req),
            timestamp: new Date().toISOString()
        });

        res.status(500).json({
            error: 'Error durante logout'
        });
    }
});

router.get('/me', async (req, res) => {
    try {
        const authHeader = req.headers.authorization;
        const token = authHeader && authHeader.split(' ')[1];

        if (!token) {
            return res.status(401).json({
                error: 'Token de acceso requerido'
            });
        }

        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        const userResult = await executeQuery(`
          SELECT id, username, email, role, is_active, last_login 
          FROM users 
          WHERE id = $1 AND is_active = true
        `, [decoded.userId]);

        if (userResult.rows.length === 0) {
            return res.status(401).json({
                error: 'Usuario no válido'
            });
        }

        const user = userResult.rows[0];

        res.json({
            user: {
                id: user.id,
                username: user.username,
                email: user.email,
                role: user.role,
                lastLogin: user.last_login
            }
        });

    } catch (error) {
        auditLogger.error('Error de verificación de autenticación', {
            error: error.message,
            ip: getClientIP(req),
            timestamp: new Date().toISOString()
        });

        res.status(401).json({
            error: 'Token inválido o expirado'
        });
    }
});

module.exports = router;