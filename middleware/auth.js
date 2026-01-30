const {verifyAccessToken, extractTokenFromHeader} = require('../utils/auth');
const {getClientIP} = require('../utils/security');
const {logSecurityEvent} = require('../utils/logger');


/**
 * Middleware para verificar tokens JWT y autenticar usuarios
 * @param {Object} req - Request object
 * @param {Object} res - Response object
 * @param {Function} next - Next function
 */
async function authenticateToken(req, res, next) {
    try {
        const token = extractTokenFromHeader(req);

        if (!token) {
            logSecurityEvent('MISSING_AUTH_TOKEN', {
                ip: getClientIP(req),
                userAgent: req.get('User-Agent'),
                endpoint: req.originalUrl,
                severity: 'low'
            });

            return res.status(401).json({
                error: 'Token de acceso requerido',
                code: 'MISSING_TOKEN'
            });
        }

        const decoded = verifyAccessToken(token);

        // AGREGAR INFORMACION DEL USUARIO AL REQUEST
        req.user = {
            id: decoded.userId,
            username: decoded.username,
            email: decoded.email,
            role: decoded.role,
            tokenId: decoded.jti
        };

        // AÑADIR TOKEN PARA POSIBLE BLACKLISTING
        req.token = token;

        next();

    } catch (error) {
        logSecurityEvent('INVALID_AUTH_TOKEN', {
            ip: getClientIP(req),
            userAgent: req.get('User-Agent'),
            endpoint: req.originalUrl,
            error: error.message,
            severity: 'medium'
        });

        return res.status(401).json({
            error: 'Token inválido o expirado',
            code: 'INVALID_TOKEN'
        });
    }
}

/**
 * Middleware opcional de autenticación (ojo, no falla si no hay token)
 * @param {Object} req - Request object
 * @param {Object} res - Response object
 * @param {Function} next - Next function
 */
async function optionalAuth(req, res, next) {
    try {
        const token = extractTokenFromHeader(req);

        if (token) {
            const decoded = verifyAccessToken(token);
            req.user = {
                id: decoded.userId,
                username: decoded.username,
                email: decoded.email,
                role: decoded.role,
                tokenId: decoded.jti
            };
            req.token = token;
        }

        next();

    } catch (error) {
        // EN AUTH OPCIONAL, SIMPLEMENTE CONTINUAR SIN USUARIO AUTENTICADO
        req.user = null;
        next();
    }
}

/**
 * Middleware para verificar roles específicos
 * @param {string|Array} allowedRoles - Roles permitidos
 * @returns {Function} Middleware function
 */
function requireRole(allowedRoles) {
    const roles = Array.isArray(allowedRoles) ? allowedRoles : [allowedRoles];

    return (req, res, next) => {
        if (!req.user) {
            return res.status(401).json({
                error: 'Autenticación requerida',
                code: 'AUTH_REQUIRED'
            });
        }

        if (!roles.includes(req.user.role)) {
            logSecurityEvent('UNAUTHORIZED_ACCESS_ATTEMPT', {
                userId: req.user.id,
                userRole: req.user.role,
                requiredRoles: roles,
                endpoint: req.originalUrl,
                ip: getClientIP(req),
                severity: 'high'
            });

            return res.status(403).json({
                error: 'Permisos insuficientes',
                code: 'INSUFFICIENT_PERMISSIONS',
                required: roles,
                current: req.user.role
            });
        }

        next();
    };
}

/**
 * Middleware para verificar q el usuario es admin
 */
const requireAdmin = requireRole('admin');

/**
 * Middleware para verificar que el usuario es el propietario del recurso o admin
 * @param {string} paramName - Nombre del parámetro que contiene el user ID
 * @returns {Function} Middleware function
 */
function requireOwnershipOrAdmin(paramName = 'userId') {
    return (req, res, next) => {
        if (!req.user) {
            return res.status(401).json({
                error: 'Autenticación requerida',
                code: 'AUTH_REQUIRED'
            });
        }

        const resourceUserId = req.params[paramName] || req.body[paramName] || req.query[paramName];

        // EL ADMIN PUEDE ACCEDER A CUALQUIER RECURSO
        if (req.user.role === 'admin') {
            return next();
        }

        // EL USUARIO DEBE SER EL PROPIETARIO DEL RECURSO
        if (req.user.id !== resourceUserId) {
            logSecurityEvent('UNAUTHORIZED_RESOURCE_ACCESS', {
                userId: req.user.id,
                attemptedResourceUserId: resourceUserId,
                endpoint: req.originalUrl,
                ip: getClientIP(req),
                severity: 'high'
            });

            return res.status(403).json({
                error: 'No tienes permisos para acceder a este recurso',
                code: 'RESOURCE_ACCESS_DENIED'
            });
        }

        next();
    };
}

/**
 * Middleware personalizado para verificar permisos específicos
 * @param {Function} permissionCheck - Función que verifica permisos
 * @returns {Function} Middleware function
 */
function requirePermission(permissionCheck) {
    return async (req, res, next) => {
        if (!req.user) {
            return res.status(401).json({
                error: 'Autenticación requerida',
                code: 'AUTH_REQUIRED'
            });
        }

        try {
            const hasPermission = await permissionCheck(req.user, req);

            if (!hasPermission) {
                logSecurityEvent('PERMISSION_CHECK_FAILED', {
                    userId: req.user.id,
                    endpoint: req.originalUrl,
                    ip: getClientIP(req),
                    severity: 'medium'
                });

                return res.status(403).json({
                    error: 'Operación no permitida',
                    code: 'OPERATION_NOT_ALLOWED'
                });
            }

            next();
        } catch (error) {
            logSecurityEvent('PERMISSION_CHECK_ERROR', {
                userId: req.user.id,
                endpoint: req.originalUrl,
                error: error.message,
                ip: getClientIP(req),
                severity: 'medium'
            });

            return res.status(500).json({
                error: 'Error verificando permisos',
                code: 'PERMISSION_CHECK_ERROR'
            });
        }
    };
}

/**
 * Middleware para verificar que la cuenta del usuario esté activa
 * @param {Object} req - Request object
 * @param {Object} res - Response object
 * @param {Function} next - Next function
 */
function requireActiveAccount(req, res, next) {
    if (!req.user) {
        return res.status(401).json({
            error: 'Autenticación requerida',
            code: 'AUTH_REQUIRED'
        });
    }

    next();
}

/**
 * Middleware para verificar que el email esté verificado
 * @param {Object} req - Request object
 * @param {Object} res - Response object
 * @param {Function} next - Next function
 */
async function requireEmailVerified(req, res, next) {
    if (!req.user) {
        return res.status(401).json({
            error: 'Autenticación requerida',
            code: 'AUTH_REQUIRED'
        });
    }

    try {
        const {executeQuery} = require('../config/database');

        const result = await executeQuery(
            'SELECT email_verified FROM users WHERE id = $1',
            [req.user.id]
        );

        if (result.rows.length === 0 || !result.rows[0].email_verified) {
            return res.status(403).json({
                error: 'Email no verificado. Verifica tu email para continuar.',
                code: 'EMAIL_NOT_VERIFIED'
            });
        }

        next();
    } catch (error) {
        return res.status(500).json({
            error: 'Error verificando estado de email',
            code: 'EMAIL_VERIFICATION_ERROR'
        });
    }
}

/**
 * Rate limiting específico por usuario autenticado
 * @param {number} maxRequests - Máximo número de requests
 * @param {number} windowMs - Ventana de tiempo en ms
 * @returns {Function} Middleware function
 */
function userRateLimit(maxRequests = 100, windowMs = 15 * 60 * 1000) {
    const userRequests = new Map();

    return (req, res, next) => {
        if (!req.user) {
            // SI NO HAY USUARIO AUTENTICADO, NO APLICAR RATE LIMITING
            return next();
        }

        const userId = req.user.id;
        const now = Date.now();
        const windowStart = now - windowMs;

        // OBTENER O CREAR REGISTRO DE REQUESTS DEL USUARIO
        if (!userRequests.has(userId)) {
            userRequests.set(userId, []);
        }

        const requests = userRequests.get(userId);

        // FILTRAR REQUESTS DENTRO DE LA VENTANA DE TIEMPO
        const recentRequests = requests.filter(timestamp => timestamp > windowStart);

        if (recentRequests.length >= maxRequests) {
            logSecurityEvent('USER_RATE_LIMIT_EXCEEDED', {
                userId: userId,
                requestCount: recentRequests.length,
                maxRequests: maxRequests,
                windowMs: windowMs,
                ip: getClientIP(req),
                endpoint: req.originalUrl,
                severity: 'medium'
            });

            return res.status(429).json({
                error: 'Demasiadas peticiones. Intenta nuevamente más tarde.',
                code: 'USER_RATE_LIMIT_EXCEEDED',
                retryAfter: Math.ceil(windowMs / 1000)
            });
        }

        // AGREGAR TIMESTAMP ACTUAL Y ACTUALIZAR
        recentRequests.push(now);
        userRequests.set(userId, recentRequests);

        next();
    };
}

/**
 * Middleware para validar que la sesión del usuario sea válida
 * @param {Object} req - Request object
 * @param {Object} res - Response object
 * @param {Function} next - Next function
 */
async function validateSession(req, res, next) {
    if (!req.user) {
        return res.status(401).json({
            error: 'Autenticación requerida',
            code: 'AUTH_REQUIRED'
        });
    }

    try {
        const {executeQuery} = require('../config/database');

        // VERIFICA QUE EL USUARIO SIGA ACTIVO Y NO HAYA CAMBIADO LA CONTRASEÑA
        const result = await executeQuery(`
          SELECT is_active, password_changed_at, last_login 
          FROM users 
          WHERE id = $1
        `, [req.user.id]);

        if (result.rows.length === 0) {
            logSecurityEvent('USER_NOT_FOUND_IN_SESSION', {
                userId: req.user.id,
                tokenId: req.user.tokenId,
                ip: getClientIP(req),
                severity: 'high'
            });

            return res.status(401).json({
                error: 'Sesión inválida',
                code: 'INVALID_SESSION'
            });
        }

        const user = result.rows[0];

        if (!user.is_active) {
            logSecurityEvent('INACTIVE_USER_ATTEMPT', {
                userId: req.user.id,
                ip: getClientIP(req),
                severity: 'high'
            });

            return res.status(401).json({
                error: 'Cuenta desactivada',
                code: 'ACCOUNT_DEACTIVATED'
            });
        }

        next();
    } catch (error) {
        logSecurityEvent('SESSION_VALIDATION_ERROR', {
            userId: req.user.id,
            error: error.message,
            ip: getClientIP(req),
            severity: 'medium'
        });

        return res.status(500).json({
            error: 'Error validando sesión',
            code: 'SESSION_VALIDATION_ERROR'
        });
    }
}

/**
 * Combina múltiples middlewares de autenticación/autorización
 * @param {...Function} middlewares - Middlewares a combinar
 * @returns {Array} Array de middlewares
 */
function combineAuthMiddleware(...middlewares) {
    return middlewares;
}

/**
 * Crea middleware condicional basado en entorno o configuración
 * @param {Function} condition - Función que determina si aplicar middleware
 * @param {Function} middleware - Middleware a aplicar condicionalmente
 * @returns {Function} Middleware condicional
 */
function conditionalMiddleware(condition, middleware) {
    return (req, res, next) => {
        if (condition(req)) {
            return middleware(req, res, next);
        }
        next();
    };
}

module.exports = {
    authenticateToken,
    optionalAuth,
    requireRole,
    requireAdmin,
    requireOwnershipOrAdmin,
    requirePermission,
    requireActiveAccount,
    requireEmailVerified,
    userRateLimit,
    validateSession,
    combineAuthMiddleware,
    conditionalMiddleware
};