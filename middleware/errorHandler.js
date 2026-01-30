const { logApplicationError, logSecurityEvent } = require('../utils/logger');
const { getClientIP } = require('../utils/security');

/**
 * Extrae información contextual del request para logging (VERSION SEGURA)
 * @param {Object} req - Request object
 * @returns {Object} Contexto del error
 */
function extractErrorContext(req) {
    return {
        method: req?.method || 'UNKNOWN',
        url: req?.originalUrl || req?.url || 'UNKNOWN',
        ip: req ? getClientIP(req) : 'UNKNOWN',
        userAgent: req?.get ? req.get('User-Agent')?.substring(0, 200) || 'UNKNOWN' : 'UNKNOWN',
        userId: req?.user?.id || null,
        sessionId: req?.sessionID || null,
        body: (req?.method === 'POST' || req?.method === 'PUT') && req?.body ?
            JSON.stringify(req.body).substring(0, 500) : null,
        query: req?.query && Object.keys(req.query).length > 0 ?
            JSON.stringify(req.query).substring(0, 200) : null,
        timestamp: new Date().toISOString()
    };
}

/**
 * Determina si un error debe ser logeado como evento de seguridad
 * @param {Error} error - Error object
 * @param {number} statusCode - HTTP status code
 * @returns {boolean} True si es un evento de seguridad
 */
function isSecurityEvent(error, statusCode) {
    if (!error || !error.message) return false;

    const securityIndicators = [
        'token', 'auth', 'permission', 'unauthorized', 'forbidden',
        'csrf', 'xss', 'injection', 'malicious', 'suspicious',
        'rate limit', 'blocked', 'blacklist', 'sql', 'script'
    ];

    const errorMessage = error.message.toLowerCase();

    return securityIndicators.some(indicator => errorMessage.includes(indicator)) ||
        [401, 403, 429].includes(statusCode);
}

/**
 * Sanitiza el mensaje de error para evitar filtración de información
 * @param {Error} error - Error object
 * @param {number} statusCode - HTTP status code
 * @returns {string} Mensaje sanitizado
 */
function sanitizeErrorMessage(error, statusCode) {
    const SAFE_ERROR_MESSAGES = {
        500: 'Error interno del servidor',
        400: 'Solicitud inválida',
        401: 'Autenticación requerida',
        403: 'Permisos insuficientes',
        404: 'Recurso no encontrado',
        409: 'Conflicto de recursos',
        422: 'Datos no procesables',
        429: 'Demasiadas solicitudes',
        413: 'Archivo demasiado grande'
    };

    if (process.env.NODE_ENV === 'production') {
        return SAFE_ERROR_MESSAGES[statusCode] || 'Error del servidor';
    }

    let message = error?.message || 'Error desconocido';

    message = message.replace(/password[:\s]*[^\s]*/gi, 'password: ***');
    message = message.replace(/token[:\s]*[^\s]*/gi, 'token: ***');
    message = message.replace(/key[:\s]*[^\s]*/gi, 'key: ***');
    message = message.replace(/secret[:\s]*[^\s]*/gi, 'secret: ***');

    return message;
}

/**
 * Middleware principal de manejo de errores
 * @param {Error} err - Error object
 * @param {Object} req - Request object
 * @param {Object} res - Response object
 * @param {Function} next - Next function
 */
function errorHandler(err, req, res, next) {
    if (res.headersSent) {
        return next(err);
    }

    const context = extractErrorContext(req);
    let statusCode = 500;
    let errorCode = 'INTERNAL_ERROR';
    let errorMessage = err?.message || 'Error interno del servidor';

    if (err?.name === 'ValidationError') {
        statusCode = 400;
        errorCode = 'VALIDATION_ERROR';
    } else if (err?.name === 'JsonWebTokenError' || (err?.message && err.message.includes('token'))) {
        statusCode = 401;
        errorCode = 'AUTHENTICATION_ERROR';
    } else if (err?.message && (err.message.includes('permission') || err.message.includes('unauthorized'))) {
        statusCode = 403;
        errorCode = 'AUTHORIZATION_ERROR';
    } else if (err?.code === '23505' || err?.code === '23503' || err?.code === '23502') {
        statusCode = 409;
        errorCode = 'DATABASE_ERROR';
        errorMessage = 'Conflicto de datos';
    } else if (err?.code === '23514') {
        // Violación de constraint
        statusCode = 400;
        errorCode = 'VALIDATION_ERROR';
        errorMessage = 'Datos inválidos';
    } else if (err?.message && (err.message.includes('rate limit') || err.message.includes('too many'))) {
        statusCode = 429;
        errorCode = 'RATE_LIMIT_ERROR';
    } else if (err?.code === 'LIMIT_FILE_SIZE' || err?.code === 'LIMIT_UNEXPECTED_FILE') {
        statusCode = 413;
        errorCode = 'FILE_UPLOAD_ERROR';
        errorMessage = 'Error en subida de archivo';
    } else if (err?.statusCode) {
        statusCode = err.statusCode;
    }

    const sanitizedMessage = sanitizeErrorMessage(err, statusCode);

    if (isSecurityEvent(err, statusCode)) {
        logSecurityEvent('ERROR_OCCURRED', {
            errorType: errorCode,
            errorMessage: err?.message || 'Unknown error',
            statusCode: statusCode,
            userId: context.userId,
            ip: context.ip,
            userAgent: context.userAgent,
            endpoint: context.url,
            severity: statusCode >= 500 ? 'high' : 'medium',
            stack: err?.stack?.substring(0, 1000) || 'No stack trace'
        });
    } else {
        logApplicationError(err, {
            errorType: errorCode,
            statusCode: statusCode,
            userId: context.userId,
            ip: context.ip,
            endpoint: context.url,
            method: context.method,
            additionalData: {
                userAgent: context.userAgent,
                query: context.query
            }
        });
    }

    const errorResponse = {
        error: sanitizedMessage,
        code: errorCode,
        timestamp: context.timestamp
    };

    if (process.env.NODE_ENV === 'development') {
        errorResponse.details = {
            stack: err?.stack?.split('\n').slice(0, 10) || ['No stack trace'], // Primeras 10 líneas del stack
            originalMessage: err?.message || 'No message'
        };
    }

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');

    res.status(statusCode).json(errorResponse);
}

/**
 * Middleware para manejar rutas no encontradas (404)
 */
function notFound(req, res, next) {
    const context = extractErrorContext(req);

    logSecurityEvent('ROUTE_NOT_FOUND', {
        url: context.url,
        method: context.method,
        ip: context.ip,
        userAgent: context.userAgent,
        userId: context.userId,
        severity: 'low'
    });

    const error = new Error(`Ruta no encontrada: ${req?.method || 'UNKNOWN'} ${req?.originalUrl || 'UNKNOWN'}`);
    error.statusCode = 404;

    next(error);
}

/**
 * Middleware para validar content-type en requests POST/PUT
 */
function validateContentType(req, res, next) {
    if (['POST', 'PUT', 'PATCH'].includes(req.method)) {
        const contentType = req.get('content-type');

        if (!contentType) {
            const error = new Error('Content-Type header requerido');
            error.statusCode = 400;
            return next(error);
        }

        const validTypes = [
            'application/json',
            'application/x-www-form-urlencoded',
            'multipart/form-data'
        ];

        const isValidType = validTypes.some(type => contentType.includes(type));

        if (!isValidType) {
            logSecurityEvent('INVALID_CONTENT_TYPE', {
                contentType: contentType,
                method: req.method,
                url: req.originalUrl,
                ip: getClientIP(req),
                severity: 'low'
            });

            const error = new Error('Content-Type no soportado');
            error.statusCode = 415;
            return next(error);
        }
    }

    next();
}

/**
 * Middleware para detectar y rechazar payloads sospechosos
 */
function detectMaliciousPayload(req, res, next) {
    if (!req.body) return next();

    try {
        const payloadString = JSON.stringify(req.body);

        const maliciousPatterns = [
            /<script[\s\S]*?>[\s\S]*?<\/script>/gi,
            /javascript\s*:/gi,
            /vbscript\s*:/gi,
            /data\s*:\s*text\/html/gi,
            /on\w+\s*=/gi,
            /eval\s*\(/gi,
            /exec\s*\(/gi,
            /\.\.\/|\.\.\\|\.\.\%2f|\.\.\%5c/gi,
            /union\s+select/gi,
            /insert\s+into|drop\s+table|delete\s+from/gi,
            /%3cscript|%3e|%22|%27/gi,
            /\$\{.*\}/g
        ];

        for (const pattern of maliciousPatterns) {
            if (pattern.test(payloadString)) {
                logSecurityEvent('MALICIOUS_PAYLOAD_DETECTED', {
                    pattern: pattern.source,
                    payload: payloadString.substring(0, 500),
                    method: req.method,
                    url: req.originalUrl,
                    ip: getClientIP(req),
                    userAgent: req.get('User-Agent') || 'UNKNOWN',
                    userId: req?.user?.id || null,
                    severity: 'high',
                    blocked: true
                });

                const error = new Error('Payload contiene contenido malicioso');
                error.statusCode = 400;
                return next(error);
            }
        }
    } catch (parseError) {
        console.error('Error parsing payload for malicious content detection:', parseError);
    }

    next();
}

module.exports = {
    errorHandler,
    notFound,
    validateContentType,
    detectMaliciousPayload
};