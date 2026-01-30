const xss = require('xss');
const crypto = require('crypto');
const {auditLogger} = require('./logger');

const xssOptions = {
    whiteList: {
        // LISTA MUY RESTRICTIVA DE TAGS PERMITIDOS
        p: ['class'],
        strong: [],
        em: [],
        u: [],
        br: []
    },
    stripIgnoreTag: true,
    stripIgnoreTagBody: ['script', 'style'],
    allowCommentTag: false,
    onIgnoreTag: function (tag, html, options) {
        // LOG DE INTENTOS DE XSS
        auditLogger.warn('XSS attempt detected', {
            tag: tag,
            html: html.substring(0, 100),
            timestamp: new Date().toISOString()
        });
    }
};

function sanitizeInput(input) {
    if (typeof input !== 'string') {
        return input;
    }

    // REMOVER CARACTERES DE CONTROL Y ESPACIOS EXTRA
    let sanitized = input.trim().replace(/[\x00-\x1F\x7F]/g, '');

    // APLICAR EL FILTRO XSS
    sanitized = xss(sanitized, xssOptions);

    // CODIFICAR CARACTERES PELIGROSOS ADICIONALES

    // Remover brackets completamente
    // Remover javascript: protocol
    // Remover data: protocol
    // Remover vbscript: protocol
    sanitized = sanitized
        .replace(/[<>]/g, '')
        .replace(/javascript:/gi, '')
        .replace(/data:/gi, '')
        .replace(/vbscript:/gi, '');

    return sanitized;
}

function sanitizeObject(obj) {
    if (obj === null || typeof obj !== 'object') {
        return typeof obj === 'string' ? sanitizeInput(obj) : obj;
    }

    if (Array.isArray(obj)) {
        return obj.map(sanitizeObject);
    }

    const sanitized = {};
    for (const [key, value] of Object.entries(obj)) {
        const sanitizedKey = sanitizeInput(key);
        sanitized[sanitizedKey] = sanitizeObject(value);
    }

    return sanitized;
}

function sanitizeQueryParams(query) {
    const sanitized = {};

    for (const [key, value] of Object.entries(query)) {
        if (!/^[a-zA-Z0-9_-]+$/.test(key)) {
            auditLogger.warn('Invalid query parameter name', {
                parameter: key,
                timestamp: new Date().toISOString()
            });
            continue;
        }

        if (typeof value === 'string') {
            sanitized[key] = sanitizeInput(value);
        } else if (Array.isArray(value)) {
            sanitized[key] = value.map(v => typeof v === 'string' ? sanitizeInput(v) : v);
        } else {
            sanitized[key] = value;
        }
    }

    return sanitized;
}

function isValidEmail(email) {
    const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
    return emailRegex.test(email) && email.length <= 255;
}

function validatePassword(password) {
    const result = {
        isValid: true,
        errors: [],
        strength: 'weak'
    };

    if (password.length < 8) {
        result.errors.push('Debe tener al menos 8 caracteres');
        result.isValid = false;
    }

    if (password.length > 128) {
        result.errors.push('No debe exceder 128 caracteres');
        result.isValid = false;
    }

    if (!/[a-z]/.test(password)) {
        result.errors.push('Debe contener al menos una letra minúscula');
        result.isValid = false;
    }

    if (!/[A-Z]/.test(password)) {
        result.errors.push('Debe contener al menos una letra mayúscula');
        result.isValid = false;
    }

    if (!/[0-9]/.test(password)) {
        result.errors.push('Debe contener al menos un número');
        result.isValid = false;
    }

    if (!/[!@#$%^&*(),.?":{}|<>]/.test(password)) {
        result.errors.push('Debe contener al menos un símbolo especial');
        result.isValid = false;
    }

    // VERIFICAR PATRONES COMUNES

    // Todos los caracteres iguales
    // Secuencias numéricas
    // Secuencias alfabéticas
    // Patrones de teclado comunes
    const weakPatterns = [
        /^(.)\1+$/,
        /^(012|123|234|345|456|567|678|789|890)+$/,
        /^(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)+$/i,
        /^(qwer|asdf|zxcv|1234|pass|admin|user)+$/i
    ];

    for (const pattern of weakPatterns) {
        if (pattern.test(password)) {
            result.errors.push('La contraseña contiene un patrón demasiado simple');
            result.isValid = false;
            break;
        }
    }

    if (result.isValid) {
        let score = 0;

        if (password.length >= 12) score += 2;
        else if (password.length >= 10) score += 1;

        // VARIEDAD DE CARACTERES
        if (/[a-z]/.test(password)) score += 1;
        if (/[A-Z]/.test(password)) score += 1;
        if (/[0-9]/.test(password)) score += 1;
        if (/[!@#$%^&*(),.?":{}|<>]/.test(password)) score += 1;

        // ENTROPÍA ADICIONAL
        // Simbolos menos comunes
        if (/[^\w\s]/.test(password)) score += 1;
        if (password.length >= 16) score += 1;

        if (score >= 7) result.strength = 'strong';
        else if (score >= 5) result.strength = 'medium';
        else result.strength = 'weak';
    }

    return result;
}

function validateUsername(username) {
    const result = {
        isValid: true,
        errors: []
    };

    if (!/^[a-zA-Z0-9_-]+$/.test(username)) {
        result.errors.push('Solo se permiten letras, números, guiones y guiones bajos');
        result.isValid = false;
    }

    if (username.length < 3) {
        result.errors.push('Debe tener al menos 3 caracteres');
        result.isValid = false;
    }

    if (username.length > 50) {
        result.errors.push('No debe exceder 50 caracteres');
        result.isValid = false;
    }

    // LISTA DE USERNAMES PROHIBIDOS
    const forbiddenUsernames = [
        'admin', 'administrator', 'root', 'system', 'user', 'guest',
        'test', 'demo', 'null', 'undefined', 'api', 'www', 'mail',
        'email', 'support', 'help', 'info', 'contact', 'service',
        'security', 'webmaster', 'moderator', 'operator'
    ];

    if (forbiddenUsernames.includes(username.toLowerCase())) {
        result.errors.push('Username no disponible');
        result.isValid = false;
    }

    return result;
}

/**
 * Obtiene la IP real del cliente considerando proxies (VERSIÓN SEGURA)
 * @param {Object} req - Request object
 * @returns {string} IP del cliente
 */
function getClientIP(req) {
    if (!req) return 'UNKNOWN';

    try {
        const forwardedFor = req.headers['x-forwarded-for'];
        const realIP = req.headers['x-real-ip'];
        const clientIP = req.headers['x-client-ip'];

        if (forwardedFor) {
            const ips = forwardedFor.split(',').map(ip => ip.trim());
            return ips[0];
        }

        if (realIP) return realIP;
        if (clientIP) return clientIP;

        return req.connection?.remoteAddress ||
            req.socket?.remoteAddress ||
            req.ip ||
            'UNKNOWN';
    } catch (error) {
        console.error('Error getting client IP:', error);
        return 'UNKNOWN';
    }
}

function getUserAgentInfo(req) {
    const userAgent = req.get('User-Agent') || 'unknown';

    const sanitizedUA = sanitizeInput(userAgent.substring(0, 500));

    return {
        raw: sanitizedUA,
        isMobile: /Mobile|Android|iPhone|iPad/.test(sanitizedUA),
        isBot: /bot|crawler|spider|crawling/i.test(sanitizedUA),
        browser: extractBrowser(sanitizedUA)
    };
}

function extractBrowser(userAgent) {
    if (userAgent.includes('Chrome')) return 'Chrome';
    if (userAgent.includes('Firefox')) return 'Firefox';
    if (userAgent.includes('Safari')) return 'Safari';
    if (userAgent.includes('Edge')) return 'Edge';
    if (userAgent.includes('Opera')) return 'Opera';
    return 'Unknown';
}

function generateSecureHash(data) {
    return crypto.createHash('sha256').update(data).digest('hex');
}

function generateSalt(length = 32) {
    return crypto.randomBytes(length).toString('base64');
}

function generateSecureId() {
    return crypto.randomUUID();
}

function generateSecureToken(length = 32) {
    return crypto.randomBytes(length).toString('base64url');
}

function isAllowedFileType(filename, allowedTypes = ['.jpg', '.jpeg', '.png', '.gif', '.pdf', '.doc', '.docx']) {
    if (!filename) return false;

    const extension = filename.toLowerCase().split('.').pop();
    return allowedTypes.includes(`.${extension}`);
}

function isAllowedFileSize(size, maxSize = 10 * 1024 * 1024) {
    return size > 0 && size <= maxSize;
}

function sanitizeMiddleware(req, res, next) {
    if (req.body) {
        req.body = sanitizeObject(req.body);
    }

    if (req.query) {
        req.query = sanitizeQueryParams(req.query);
    }

    if (req.params) {
        req.params = sanitizeObject(req.params);
    }

    next();
}

function suspiciousActivityMiddleware(req, res, next) {
    const userAgent = req.get('User-Agent') || '';
    const path = req.path;
    const clientIP = getClientIP(req);

    // PATRONES SOSPECHOSOS
    // Path traversal
    // SQL injection
    // XSS attempt
    // Code injection
    // Command injection
    // PHP globals
    // PHP obfuscation
    const suspiciousPatterns = [
        /\.\./g,
        /union.*select/i,
        /<script/i,
        /eval\(/i,
        /exec\(/i,
        /\$_[A-Z]+/i,
        /base64_decode/i,
    ];

    const queryString = req.url.includes('?') ? req.url.split('?')[1] : '';
    const fullContent = `${path} ${queryString} ${JSON.stringify(req.body || {})}`;

    for (const pattern of suspiciousPatterns) {
        if (pattern.test(fullContent)) {
            auditLogger.error('Suspicious activity detected', {
                ip: clientIP,
                userAgent: userAgent.substring(0, 200),
                path: path,
                pattern: pattern.source,
                timestamp: new Date().toISOString()
            });

            // EN UN AMBIENTE DE PRODUCCIÓN, SE PUEDE BLOQUEAR LA IP O TOMAR OTRAS MEDIDAS DE ACUERDO A LOS LINEAMIENTOS DE LA INSTITUCIÓN
            break;
        }
    }

    next();
}

module.exports = {
    sanitizeInput,
    sanitizeObject,
    sanitizeQueryParams,
    sanitizeMiddleware,
    isValidEmail,
    validatePassword,
    validateUsername,
    getClientIP,
    getUserAgentInfo,
    generateSecureHash,
    generateSalt,
    generateSecureId,
    generateSecureToken,
    isAllowedFileType,
    isAllowedFileSize,
    suspiciousActivityMiddleware
};