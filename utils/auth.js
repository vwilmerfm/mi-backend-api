const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const {executeQuery} = require('../config/database');
const {auditLogger} = require('./logger');

// BLACKLIST EN MEMORIA PARA TOKENS: OJO EN PRODUCCION USAR REDIS
const tokenBlacklist = new Set();

const JWT_SECRET = process.env.JWT_SECRET;
const JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;
const ACCESS_TOKEN_EXPIRY = process.env.ACCESS_TOKEN_EXPIRY;
const REFRESH_TOKEN_EXPIRY = process.env.REFRESH_TOKEN_EXPIRY;

// VERIFICAR QUE LAS CLAVES SECRETAS ESTEN CONFIGURADAS EN PRODUCCION
if (process.env.NODE_ENV === 'production') {
    if (JWT_SECRET.includes('change-in-production') || JWT_REFRESH_SECRET.includes('change-in-production')) {
        throw new Error('Los secretos de JWT deben cambiarse en producción!');
    }
}

function generateAccessToken(user) {
    const payload = {
        userId: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
        tokenType: 'access'
    };

    const options = {
        expiresIn: ACCESS_TOKEN_EXPIRY,
        issuer: 'security-task-manager',
        audience: 'task-manager-users',
        subject: user.id.toString(),
        jwtid: crypto.randomUUID()
    };

    return jwt.sign(payload, JWT_SECRET, options);
}

async function generateRefreshToken(userId, clientIP, userAgent) {
    try {
        const tokenId = crypto.randomUUID();
        const tokenPayload = {
            userId: userId,
            tokenId: tokenId,
            tokenType: 'refresh'
        };

        const refreshToken = jwt.sign(tokenPayload, JWT_REFRESH_SECRET, {
            expiresIn: REFRESH_TOKEN_EXPIRY,
            issuer: 'security-task-manager',
            audience: 'task-manager-refresh',
            subject: userId.toString(),
            jwtid: tokenId
        });

        const tokenHash = crypto.createHash('sha256').update(refreshToken).digest('hex');

        const expiresAt = new Date();
        expiresAt.setTime(expiresAt.getTime() + (7 * 24 * 60 * 60 * 1000));

        // GUARDAR EN LA BASE DE DATOS
        await executeQuery(`
          INSERT INTO refresh_tokens (token_hash, user_id, expires_at, created_ip, user_agent)
          VALUES ($1, $2, $3, $4, $5)
        `, [tokenHash, userId, expiresAt, clientIP, userAgent]);

        // LIMPIAR LOS TOKENS EXPIRADOS DEL USUARIO OJO MANTENER MÁXIMO 5 TOKENS ACTIVOS
        await executeQuery(`
          DELETE FROM refresh_tokens 
          WHERE user_id = $1 
          AND (
            expires_at < CURRENT_TIMESTAMP 
            OR revoked_at IS NOT NULL
            OR id NOT IN (
              SELECT id FROM refresh_tokens 
              WHERE user_id = $1 
              AND expires_at > CURRENT_TIMESTAMP 
              AND revoked_at IS NULL
              ORDER BY created_at DESC 
              LIMIT 5
            )
          )
        `, [userId]);

        auditLogger.info('Refresh token generated', {
            userId: userId,
            tokenId: tokenId,
            ip: clientIP,
            expiresAt: expiresAt.toISOString()
        });

        return refreshToken;

    } catch (error) {
        auditLogger.error('Error generating refresh token', {
            error: error.message,
            userId: userId
        });
        throw new Error('Error generando refresh token');
    }
}

async function verifyRefreshToken(refreshToken) {
    try {
        const decoded = jwt.verify(refreshToken, JWT_REFRESH_SECRET);

        if (decoded.tokenType !== 'refresh') {
            throw new Error('Tipo de token inválido');
        }

        // GENERAR LE HASH PARA BUSCAR EN BD
        const tokenHash = crypto.createHash('sha256').update(refreshToken).digest('hex');

        // VERIFICAR QUE EL TOKEN EXISTA Y NO ESTE REVOCADO
        const tokenResult = await executeQuery(`
          SELECT rt.*, u.is_active 
          FROM refresh_tokens rt
          JOIN users u ON rt.user_id = u.id
          WHERE rt.token_hash = $1 
          AND rt.expires_at > CURRENT_TIMESTAMP 
          AND rt.revoked_at IS NULL
          AND u.is_active = true
        `, [tokenHash]);

        if (tokenResult.rows.length === 0) {
            auditLogger.warn('Se utilizó un token de actualización no válido', {
                tokenId: decoded.jwtid,
                userId: decoded.userId
            });
            throw new Error('Token inválido o expirado');
        }

        return decoded;

    } catch (error) {
        auditLogger.error('Error al verificar el token de actualización', {
            error: error.message
        });
        throw new Error('Token inválido o expirado');
    }
}

async function revokeRefreshToken(refreshToken) {
    try {
        const tokenHash = crypto.createHash('sha256').update(refreshToken).digest('hex');

        const result = await executeQuery(`
          UPDATE refresh_tokens 
          SET revoked_at = CURRENT_TIMESTAMP 
          WHERE token_hash = $1 AND revoked_at IS NULL
          RETURNING user_id
        `, [tokenHash]);

        if (result.rows.length > 0) {
            auditLogger.info('Token de actualización revocado', {
                userId: result.rows[0].user_id,
                timestamp: new Date().toISOString()
            });
            return true;
        }

        return false;

    } catch (error) {
        auditLogger.error('Error al revocar el token de actualización', {
            error: error.message
        });
        return false;
    }
}

async function revokeAllUserTokens(userId) {
    try {
        const result = await executeQuery(`
          UPDATE refresh_tokens 
          SET revoked_at = CURRENT_TIMESTAMP 
          WHERE user_id = $1 AND revoked_at IS NULL
        `, [userId]);

        auditLogger.info('Todos los tokens de usuario revocados', {
            userId: userId,
            revokedCount: result.rowCount,
            timestamp: new Date().toISOString()
        });

        return result.rowCount;

    } catch (error) {
        auditLogger.error('Error al revocar todos los tokens de usuario', {
            error: error.message,
            userId: userId
        });
        return 0;
    }
}

async function blacklistToken(token) {
    try {
        const decoded = jwt.decode(token);
        if (decoded && decoded.exp) {
            // SOLO MANTENER EN BLACKLIST HASTA QUE EXPIRE NATURALMENTE
            const expirationTime = decoded.exp * 1000;
            const now = Date.now();

            if (expirationTime > now) {
                tokenBlacklist.add(token);

                // PROGRAMAR ELIMINACION AUTOMATICA DE LA BLACKLIST
                setTimeout(() => {
                    tokenBlacklist.delete(token);
                }, expirationTime - now);

                auditLogger.info('Token en la lista negra', {
                    tokenId: decoded.jwtid,
                    userId: decoded.userId,
                    expiresAt: new Date(expirationTime).toISOString()
                });
            }
        }
    } catch (error) {
        auditLogger.error('Error blacklisting token', {
            error: error.message
        });
    }
}

function isTokenBlacklisted(token) {
    return tokenBlacklist.has(token);
}

function verifyAccessToken(token) {
    try {
        if (isTokenBlacklisted(token)) {
            throw new Error('Token revocado');
        }

        const decoded = jwt.verify(token, JWT_SECRET);

        if (decoded.tokenType !== 'access') {
            throw new Error('Tipo de token inválido');
        }

        return decoded;

    } catch (error) {
        auditLogger.error('Error verifying access token', {
            error: error.message
        });
        throw new Error('Token inválido o expirado');
    }
}

function extractTokenFromHeader(req) {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
        return null;
    }

    const parts = authHeader.split(' ');

    if (parts.length !== 2 || parts[0] !== 'Bearer') {
        return null;
    }

    return parts[1];
}

function generatePasswordResetToken(userId) {
    const payload = {
        userId: userId,
        tokenType: 'password_reset',
        timestamp: Date.now()
    };

    return jwt.sign(payload, JWT_SECRET, {
        expiresIn: '1h',
        issuer: 'security-task-manager',
        audience: 'password-reset',
        subject: userId.toString(),
        jwtid: crypto.randomUUID()
    });
}

function verifyPasswordResetToken(token) {
    try {
        const decoded = jwt.verify(token, JWT_SECRET);

        if (decoded.tokenType !== 'password_reset') {
            throw new Error('Tipo de token inválido');
        }

        return decoded;

    } catch (error) {
        auditLogger.error('Error verifying password reset token', {
            error: error.message
        });
        throw new Error('Token de reset inválido o expirado');
    }
}

function cleanupBlacklist() {
    const sizeBefore = tokenBlacklist.size;

    auditLogger.info('Se completó la limpieza de la lista negra', {
        tokensBefore: sizeBefore,
        tokensAfter: tokenBlacklist.size
    });
}

// EJECUTAR LIMPIEZA CADA 30 MINUTOS
setInterval(cleanupBlacklist, 30 * 60 * 1000);

module.exports = {
    generateAccessToken,
    generateRefreshToken,
    verifyRefreshToken,
    revokeRefreshToken,
    revokeAllUserTokens,
    verifyAccessToken,
    blacklistToken,
    isTokenBlacklisted,
    extractTokenFromHeader,
    generatePasswordResetToken,
    verifyPasswordResetToken,
    cleanupBlacklist
};