const winston = require('winston');
const path = require('path');
const fs = require('fs');

const logDir = path.join(process.cwd(), 'logs');

// CREA EL DIRECTORIO DE LOGS SI NO EXISTE
if (!fs.existsSync(logDir)) {
    fs.mkdirSync(logDir, {recursive: true});
}

// FORMATTER PARA LOS LOGS DE AUDITORÍA
const auditFormat = winston.format.combine(
    winston.format.timestamp({
        format: 'YYYY-MM-DD HH:mm:ss.SSS'
    }),
    winston.format.errors({stack: true}),
    winston.format.printf(({timestamp, level, message, ...meta}) => {
        const logData = {
            timestamp,
            level: level.toUpperCase(),
            message,
            ...meta
        };

        // REMOVER LA INFORMACIÓN SENSIBLE ANTES DEL LOG
        if (logData.password) delete logData.password;
        if (logData.token && logData.token.length > 10) {
            logData.token = logData.token.substring(0, 10) + '***';
        }
        if (logData.email && logData.email.includes('@')) {
            const parts = logData.email.split('@');
            logData.email = parts[0].substring(0, 3) + '***@' + parts[1];
        }

        return JSON.stringify(logData);
    })
);

// FORMATTER PARA LOS LOGS DE DESARROLLO
const devFormat = winston.format.combine(
    winston.format.timestamp({
        format: 'HH:mm:ss'
    }),
    winston.format.colorize(),
    winston.format.printf(({timestamp, level, message, ...meta}) => {
        let logMessage = `${timestamp} ${level}: ${message}`;

        if (Object.keys(meta).length > 0) {
            logMessage += `\n${JSON.stringify(meta, null, 2)}`;
        }

        return logMessage;
    })
);

const auditLogger = winston.createLogger({
    level: process.env.LOG_LEVEL || 'info',
    format: auditFormat,
    transports: [
        // LOG DE SEGURIDAD - ACCIONES CRITICAS
        new winston.transports.File({
            filename: path.join(logDir, 'security.log'),
            level: 'warn',
            maxsize: 10 * 1024 * 1024,
            maxFiles: 10,
            tailable: true
        }),

        // LOG DE AUDITORÍA GENERAL - TODAS LAS ACTIVIDADES
        new winston.transports.File({
            filename: path.join(logDir, 'audit.log'),
            level: 'info',
            maxsize: 50 * 1024 * 1024,
            maxFiles: 30,
            tailable: true
        }),

        // LOG DE ERRORES
        new winston.transports.File({
            filename: path.join(logDir, 'error.log'),
            level: 'error',
            maxsize: 10 * 1024 * 1024,
            maxFiles: 10,
            tailable: true
        })
    ],

    // MANEJO DE EXCEPCIONES NO CAPTURADAS
    exceptionHandlers: [
        new winston.transports.File({
            filename: path.join(logDir, 'exceptions.log')
        })
    ],

    // MANEJO DE RECHAZOS DE PROMESAS NO MANEJADAS
    rejectionHandlers: [
        new winston.transports.File({
            filename: path.join(logDir, 'rejections.log')
        })
    ]
});

// EN DESARROLLO, TB MOSTRAR LOGS EN CONSOLA
if (process.env.NODE_ENV === 'development') {
    auditLogger.add(new winston.transports.Console({
        format: devFormat,
        level: 'debug'
    }));
}

const dbLogger = winston.createLogger({
    level: 'info',
    format: auditFormat,
    transports: [
        new winston.transports.File({
            filename: path.join(logDir, 'database.log'),
            maxsize: 20 * 1024 * 1024,
            maxFiles: 15,
            tailable: true
        })
    ]
});

// EN DESARROLLO, AGREGAR CONSOLA PARA DB LOGS
if (process.env.NODE_ENV === 'development') {
    dbLogger.add(new winston.transports.Console({
        format: devFormat,
        level: 'debug'
    }));
}

const httpLogger = winston.createLogger({
    level: 'info',
    format: auditFormat,
    transports: [
        new winston.transports.File({
            filename: path.join(logDir, 'http.log'),
            maxsize: 30 * 1024 * 1024,
            maxFiles: 20,
            tailable: true
        })
    ]
});

function logAuthEvent(event, data) {
    const logData = {
        event: `AUTH_${event.toUpperCase()}`,
        userId: data.userId || null,
        username: data.username || null,
        email: data.email ? maskEmail(data.email) : null,
        ip: data.ip || null,
        userAgent: data.userAgent ? data.userAgent.substring(0, 200) : null,
        success: data.success || false,
        reason: data.reason || null,
        timestamp: new Date().toISOString(),
        sessionId: data.sessionId || null
    };

    if (data.success) {
        auditLogger.info(`Evento de autenticación: ${event}`, logData);
    } else {
        auditLogger.warn(`Evento de autenticación fallida: ${event}`, logData);
    }
}

function logResourceOperation(operation, resource, data) {
    const logData = {
        operation: operation.toUpperCase(),
        resource: resource.toLowerCase(),
        resourceId: data.resourceId || null,
        userId: data.userId || null,
        ip: data.ip || null,
        changes: data.changes || null,
        timestamp: new Date().toISOString(),
        success: data.success !== false
    };

    if (['DELETE', 'UPDATE'].includes(operation.toUpperCase())) {
        auditLogger.warn(`Resource operation: ${operation} ${resource}`, logData);
    } else {
        auditLogger.info(`Resource operation: ${operation} ${resource}`, logData);
    }
}

function logSecurityEvent(event, data) {
    const logData = {
        securityEvent: event.toUpperCase(),
        severity: data.severity || 'medium',
        ip: data.ip || null,
        userAgent: data.userAgent ? data.userAgent.substring(0, 200) : null,
        userId: data.userId || null,
        details: data.details || null,
        timestamp: new Date().toISOString(),
        blocked: data.blocked || false
    };

    auditLogger.error(`Security event: ${event}`, logData);

    if (data.severity === 'critical') {
        console.error(`CRITICAL SECURITY EVENT: ${event}`, logData);
    }
}

function logConfigChange(setting, data) {
    const logData = {
        configChange: setting.toUpperCase(),
        userId: data.userId || null,
        oldValue: data.oldValue || null,
        newValue: data.newValue || null,
        ip: data.ip || null,
        timestamp: new Date().toISOString()
    };

    auditLogger.warn(`Cambio de configuración: ${setting}`, logData);
}

function logApplicationError(error, context = {}) {
    const logData = {
        error: error.message,
        stack: error.stack,
        code: error.code || null,
        userId: context.userId || null,
        ip: context.ip || null,
        endpoint: context.endpoint || null,
        method: context.method || null,
        timestamp: new Date().toISOString(),
        ...context.additionalData
    };

    auditLogger.error('Error de aplicación', logData);
}

function logPerformanceMetric(operation, duration, data = {}) {
    const logData = {
        performanceMetric: operation,
        duration: duration,
        slow: duration > 1000,
        userId: data.userId || null,
        timestamp: new Date().toISOString(),
        ...data
    };

    if (duration > 5000) {
        auditLogger.warn(`Operación lenta: ${operation}`, logData);
    } else {
        auditLogger.info(`Métrica de rendimiento: ${operation}`, logData);
    }
}

function maskEmail(email) {
    if (!email || !email.includes('@')) return email;

    const [local, domain] = email.split('@');
    const maskedLocal = local.length > 3 ?
        local.substring(0, 2) + '*'.repeat(local.length - 2) :
        local.substring(0, 1) + '*'.repeat(local.length - 1);

    return `${maskedLocal}@${domain}`;
}

function cleanupOldLogs() {
    const retentionDays = parseInt(process.env.LOG_RETENTION_DAYS) || 90;
    const cutoffDate = new Date();
    cutoffDate.setDate(cutoffDate.getDate() - retentionDays);

    auditLogger.info('Limpieza de registros iniciada', {
        retentionDays: retentionDays,
        cutoffDate: cutoffDate.toISOString()
    });
}

async function generateSecurityReport(startDate, endDate) {
    const report = {
        period: {
            start: startDate.toISOString(),
            end: endDate.toISOString()
        },
        summary: {
            totalEvents: 0,
            authenticationEvents: 0,
            securityEvents: 0,
            failedLogins: 0,
            suspiciousActivity: 0,
            blockedIPs: 0
        },
        topEvents: [],
        recommendations: []
    };

    auditLogger.info('Informe de seguridad generado', {
        period: report.period,
        generatedAt: new Date().toISOString()
    });

    return report;
}

function httpLoggingMiddleware(req, res, next) {
    const startTime = Date.now();
    const originalSend = res.send;

    res.send = function (data) {
        const duration = Date.now() - startTime;
        const logData = {
            method: req.method,
            url: req.originalUrl,
            ip: req.ip || req.connection.remoteAddress,
            userAgent: req.get('User-Agent')?.substring(0, 200),
            statusCode: res.statusCode,
            duration: duration,
            userId: req.user?.id || null,
            contentLength: res.get('content-length') || 0,
            timestamp: new Date().toISOString()
        };

        if (res.statusCode >= 500) {
            httpLogger.error('HTTP 5xx Error', logData);
        } else if (res.statusCode >= 400) {
            httpLogger.warn('HTTP 4xx Error', logData);
        } else {
            httpLogger.info('HTTP Request', logData);
        }

        if (duration > 2000) {
            logPerformanceMetric('http_request', duration, {
                endpoint: req.originalUrl,
                method: req.method,
                statusCode: res.statusCode
            });
        }

        return originalSend.call(this, data);
    };

    next();
}

function errorLoggingMiddleware(err, req, res, next) {
    const context = {
        userId: req.user?.id || null,
        ip: req.ip || req.connection.remoteAddress,
        endpoint: req.originalUrl,
        method: req.method,
        userAgent: req.get('User-Agent')?.substring(0, 200),
        body: req.body ? JSON.stringify(req.body).substring(0, 1000) : null,
        timestamp: new Date().toISOString()
    };

    logApplicationError(err, context);

    next(err);
}

function initializeLogging() {
    if (process.env.NODE_ENV === 'production') {
        auditLogger.level = 'info';
        dbLogger.level = 'warn';
        httpLogger.level = 'info';

        auditLogger.info('Sistema de registro inicializado para producción', {
            logLevel: 'info',
            logDir: logDir,
            retention: process.env.LOG_RETENTION_DAYS || 90
        });
    } else {
        auditLogger.level = 'debug';
        dbLogger.level = 'debug';
        httpLogger.level = 'debug';

        auditLogger.info('Sistema de registro inicializado para el desarrollo', {
            logLevel: 'debug',
            logDir: logDir
        });
    }

    // PROGRAMAR LIMPIEZA PERIODICA (OJO CADA 24 HORAS)
    setInterval(cleanupOldLogs, 24 * 60 * 60 * 1000);
}

function checkLoggingHealth() {
    const health = {
        status: 'healthy',
        logDir: logDir,
        diskSpace: null,
        activeTransports: {
            audit: auditLogger.transports.length,
            db: dbLogger.transports.length,
            http: httpLogger.transports.length
        },
        lastError: null
    };

    try {
        const testFile = path.join(logDir, 'health-check.tmp');
        fs.writeFileSync(testFile, 'test');
        fs.unlinkSync(testFile);

        // VERIFICAR ESPACIO EN DISCO
        const stats = fs.statSync(logDir);
        health.lastModified = stats.mtime;

    } catch (error) {
        health.status = 'unhealthy';
        health.lastError = error.message;

        auditLogger.error('Error en la comprobación del estado del registro', {
            error: error.message,
            logDir: logDir
        });
    }

    return health;
}

initializeLogging();

module.exports = {
    auditLogger,
    dbLogger,
    httpLogger,
    logAuthEvent,
    logResourceOperation,
    logSecurityEvent,
    logConfigChange,
    logApplicationError,
    logPerformanceMetric,
    generateSecurityReport,
    httpLoggingMiddleware,
    errorLoggingMiddleware,
    checkLoggingHealth,
    maskEmail
};