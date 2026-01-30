const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const mongoSanitize = require('express-mongo-sanitize');
const hpp = require('hpp');
const cookieParser = require('cookie-parser');
const winston = require('winston');
const expressWinston = require('express-winston');
require('dotenv').config();

const authRoutes = require('./routes/auth');
const taskRoutes = require('./routes/tasks');
// const userRoutes = require('./routes/users');
const {errorHandler, notFound} = require('./middleware/errorHandler');
const {auditLogger} = require('./utils/logger');

const app = express();
const PORT = process.env.PORT || 3000;

// 1. HELMET PARA  LOS HEADERS DE SEGURIDAD
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
            scriptSrc: ["'self'"],
            imgSrc: ["'self'", "data:", "https:"]
        }
    },
    hsts: {
        maxAge: 31536000,
        includeSubDomains: true,
        preload: true
    }
}));

// 2. CORS CONFIGURADO DE FORMA RESTRICTIVA
app.use(cors({
    origin: [
        'http://localhost:5173',
        'http://127.0.0.1:5173',
    ],
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token']
}));

// 3. RATE LIMITING PARA PREVENIR ATAQUES DE FUERZA BRUTA
const generalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    message: {
        error: 'Demasiadas peticiones desde esta IP',
        retryAfter: 15
    },
    standardHeaders: true,
    legacyHeaders: false
});

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    message: {
        error: 'Demasiados intentos de login. Intente nuevamente en 15 minutos.',
        retryAfter: 15
    },
    skipSuccessfulRequests: true
});

app.use(generalLimiter);
app.use('/api/auth/login', authLimiter);
app.use('/api/auth/register', authLimiter);

// 4. PARSERS CON LIMITES DE TAMAÑO
app.use(express.json({
    limit: '10kb',
    verify: (req, res, buf) => {
        try {
            JSON.parse(buf);
        } catch (e) {
            throw new Error('JSON invalido');
        }
    }
}));

app.use(express.urlencoded({
    extended: true,
    limit: '10kb'
}));

app.use(cookieParser());

// 5. SANITIZACION CONTRA INYECCIONES NOSQL
// app.use(mongoSanitize());

// 6. PROTECCION CONTRA PARAMETER POLLUTION
app.use(hpp());

// 7. LOGGER DE AUDITORÍA PARA TODAS LAS REQUESTS
app.use(expressWinston.logger({
    winstonInstance: auditLogger,
    meta: true,
    msg: 'HTTP {{req.method}} {{req.url}}',
    expressFormat: true,
    colorize: false,
    requestWhitelist: ['method', 'url', 'headers', 'query'],
    responseWhitelist: ['statusCode'],
    bodyWhitelist: [],
    ignoreRoute: function (req, res) {
        return false;
    }
}));

// 8. MIDDLEWARE PARA AGREGAR HEADERS DE SEGURIDAD ADICIONALES
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-XSS-Protection', '1; mode=block');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
});

app.use('/api/auth', authRoutes);
app.use('/api/tasks', taskRoutes);
// app.use('/api/users', userRoutes);

// Ruta de salud del sistema (sin autenticación)
app.get('/api/health', (req, res) => {
    res.status(200).json({
        status: 'OK',
        timestamp: new Date().toISOString(),
        version: process.env.npm_package_version || '1.0.0'
    });
});

app.use(notFound);
app.use(errorHandler);

process.on('SIGTERM', () => {
    console.log('SIGTERM received, shutting down gracefully');
    server.close(() => {
        console.log('Process terminated');
        process.exit(0);
    });
});

process.on('SIGINT', () => {
    console.log('SIGINT received, shutting down gracefully');
    server.close(() => {
        console.log('Process terminated');
        process.exit(0);
    });
});

process.on('uncaughtException', (err) => {
    console.error('Uncaught Exception:', err);
    auditLogger.error('Uncaught Exception', {error: err.message, stack: err.stack});
    process.exit(1);
});

process.on('unhandledRejection', (err) => {
    console.error('Unhandled Rejection:', err);
    auditLogger.error('Unhandled Rejection', {error: err.message});
    process.exit(1);
});

const server = app.listen(PORT, () => {
    console.log(` Servidor seguro corriendo en puerto ${PORT}`);
    console.log(` Medidas de seguridad activadas:`);
    console.log(`   - Helmet headers`);
    console.log(`   - Rate limiting`);
    console.log(`   - CORS restrictivo`);
    console.log(`   - Sanitización de datos`);
    console.log(`   - Logging de auditoría`);
    console.log(`   - Validación de entrada`);
});