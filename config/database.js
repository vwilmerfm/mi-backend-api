const {Pool} = require('pg');
const winston = require('winston');

// LOGGER ESPECIFICO PARA LA BASE DE DATOS
const dbLogger = winston.createLogger({
    level: 'info',
    format: winston.format.combine(
        winston.format.timestamp(),
        winston.format.errors({stack: true}),
        winston.format.json()
    ),
    transports: [
        new winston.transports.File({filename: 'logs/database.log'}),
        new winston.transports.Console({
            format: winston.format.simple()
        })
    ]
});

// CONFIG DE CONEXION A POSTGRESQL
const pool = new Pool({
    user: process.env.DB_USER,
    host: process.env.DB_HOST || 'localhost',
    database: process.env.DB_NAME,
    password: process.env.DB_PASSWORD,
    port: process.env.DB_PORT || 5432,

    // CONFIG DE SEGURIDAD
    ssl: process.env.NODE_ENV === 'production' ? {
        rejectUnauthorized: false,
    } : false,

    // POOL DE CONEXIONES PARA EVITAR AGOTAMIENTO
    max: 20,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 2000,

    // CONFIG DE STATEMENT TIMEOUT
    query_timeout: 30000,
    statement_timeout: 30000
});

if (process.env.NODE_ENV === 'development') {
    const originalQuery = pool.query;
    pool.query = function (...args) {
        const query = args[0];
        const params = args[1];

        // Log solo el tipo de consulta, no los datos sensibles
        const queryType = query.trim().split(' ')[0].toUpperCase();
        dbLogger.info(`DB Query: ${queryType}`, {
            type: queryType,
            paramCount: params ? params.length : 0
        });

        return originalQuery.apply(this, args);
    };
}

// FUNCION PARA EJECUTAR CONSULTAS CON MANEJO DE ERRORES
async function executeQuery(query, params = []) {
    const client = await pool.connect();
    try {
        // LOG DE AUDITORIA PARA OPERACIONES
        const queryType = query.trim().split(' ')[0].toUpperCase();
        if (['DELETE', 'UPDATE', 'INSERT'].includes(queryType)) {
            dbLogger.info(`Ejecutando ${queryType} operacion`, {
                type: queryType,
                timestamp: new Date().toISOString()
            });
        }

        const result = await client.query(query, params);
        return result;
    } catch (error) {
        // SOLO LOS PRIMEROS 150 CARACTERES
        dbLogger.error('Error de consulta de base de datos', {
            error: error.message,
            code: error.code,
            query: query.substring(0, 150) + '...',
            timestamp: new Date().toISOString()
        });
        throw error;
    } finally {
        client.release();
    }
}

// FUNCION PARA TRANSACCIONES SEGURAS
async function executeTransaction(queries) {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');

        const results = [];
        for (const {query, params} of queries) {
            const result = await client.query(query, params);
            results.push(result);
        }

        await client.query('COMMIT');
        dbLogger.info('Transacción completada exitosamente', {
            queryCount: queries.length,
            timestamp: new Date().toISOString()
        });

        return results;
    } catch (error) {
        await client.query('ROLLBACK');
        dbLogger.error('Transacción revertida', {
            error: error.message,
            queryCount: queries.length,
            timestamp: new Date().toISOString()
        });
        throw error;
    } finally {
        client.release();
    }
}

async function checkDatabaseHealth() {
    try {
        const result = await executeQuery('SELECT 1 as health_check');
        return result.rows[0].health_check === 1;
    } catch (error) {
        dbLogger.error('Error en la comprobación del estado de la base de datos', {error: error.message});
        return false;
    }
}

async function closeDatabaseConnection() {
    try {
        await pool.end();
        dbLogger.info('Grupo de conexiones de base de datos cerrado');
    } catch (error) {
        dbLogger.error('Error al cerrar la conexión a la base de datos', {error: error.message});
    }
}

module.exports = {
    pool,
    executeQuery,
    executeTransaction,
    checkDatabaseHealth,
    closeDatabaseConnection,
    dbLogger
};