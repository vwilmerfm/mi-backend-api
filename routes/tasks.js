const express = require('express');
const {body, param, query, validationResult} = require('express-validator');
const rateLimit = require('express-rate-limit');

const {executeQuery, executeTransaction} = require('../config/database');
const {
    authenticateToken,
    requireOwnershipOrAdmin,
    userRateLimit,
    validateSession
} = require('../middleware/auth');
const {sanitizeInput, getClientIP} = require('../utils/security');
const {logResourceOperation, logSecurityEvent} = require('../utils/logger');

const router = express.Router();

const taskCreationLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 50,
    message: {
        error: 'Demasiadas tareas creadas. Intenta nuevamente en 15 minutos.',
        code: 'TASK_CREATION_LIMIT_EXCEEDED'
    },
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => `task-creation-${getClientIP(req)}-${req.user?.id || 'anonymous'}`
});

const taskUpdateLimiter = rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 100,
    message: {
        error: 'Demasiadas actualizaciones. Intenta nuevamente en 5 minutos.',
        code: 'TASK_UPDATE_LIMIT_EXCEEDED'
    },
    keyGenerator: (req) => `task-update-${req.user?.id || getClientIP(req)}`
});

const createTaskValidation = [
    body('title')
        .trim()
        .isLength({min: 1, max: 255})
        .withMessage('Título debe tener entre 1 y 255 caracteres')
        .matches(/^[a-zA-Z0-9\s\-_.,!?()áéíóúñüÁÉÍÓÚÑÜ]+$/)
        .withMessage('Título contiene caracteres no válidos'),

    body('description')
        .optional()
        .trim()
        .isLength({max: 5000})
        .withMessage('Descripción no debe exceder 5000 caracteres'),

    body('priority')
        .optional()
        .isIn(['low', 'medium', 'high', 'urgent'])
        .withMessage('Prioridad debe ser: low, medium, high, urgent'),

    body('status')
        .optional()
        .isIn(['pending', 'in_progress', 'completed', 'cancelled'])
        .withMessage('Estado debe ser: pending, in_progress, completed, cancelled'),

    body('due_date')
        .optional()
        .isISO8601()
        .withMessage('Fecha de vencimiento debe ser una fecha válida ISO8601')
        .custom((value) => {
            if (new Date(value) < new Date()) {
                throw new Error('Fecha de vencimiento no puede ser en el pasado');
            }
            return true;
        }),

    body('assigned_to')
        .optional()
        .isUUID()
        .withMessage('ID de usuario asignado debe ser un UUID válido'),

    body('is_private')
        .optional()
        .isBoolean()
        .withMessage('is_private debe ser un valor booleano')
];

const updateTaskValidation = [
    param('id')
        .isUUID()
        .withMessage('ID de tarea debe ser un UUID válido'),

    body('title')
        .optional()
        .trim()
        .isLength({min: 1, max: 255})
        .withMessage('Título debe tener entre 1 y 255 caracteres')
        .matches(/^[a-zA-Z0-9\s\-_.,!?()áéíóúñüÁÉÍÓÚÑÜ]+$/)
        .withMessage('Título contiene caracteres no válidos'),

    body('description')
        .optional()
        .trim()
        .isLength({max: 5000})
        .withMessage('Descripción no debe exceder 5000 caracteres'),

    body('priority')
        .optional()
        .isIn(['low', 'medium', 'high', 'urgent'])
        .withMessage('Prioridad debe ser: low, medium, high, urgent'),

    body('status')
        .optional()
        .isIn(['pending', 'in_progress', 'completed', 'cancelled'])
        .withMessage('Estado debe ser: pending, in_progress, completed, cancelled'),

    body('due_date')
        .optional()
        .isISO8601()
        .withMessage('Fecha de vencimiento debe ser una fecha válida ISO8601'),

    body('assigned_to')
        .optional()
        .isUUID()
        .withMessage('ID de usuario asignado debe ser un UUID válido')
];

const getTasksValidation = [
    query('status')
        .optional()
        .isIn(['pending', 'in_progress', 'completed', 'cancelled'])
        .withMessage('Filtro de estado inválido'),

    query('priority')
        .optional()
        .isIn(['low', 'medium', 'high', 'urgent'])
        .withMessage('Filtro de prioridad inválido'),

    query('limit')
        .optional()
        .isInt({min: 1, max: 100})
        .withMessage('Límite debe ser entre 1 y 100'),

    query('offset')
        .optional()
        .isInt({min: 0})
        .withMessage('Offset debe ser mayor o igual a 0'),

    query('search')
        .optional()
        .trim()
        .isLength({max: 100})
        .withMessage('Búsqueda no debe exceder 100 caracteres')
        .matches(/^[a-zA-Z0-9\s\-_.áéíóúñüÁÉÍÓÚÑÜ]*$/)
        .withMessage('Término de búsqueda contiene caracteres no válidos')
];

/**
 * Verifica si un usuario puede acceder a una tarea específica
 * @param {string} taskId - ID de la tarea
 * @param {Object} user - Usuario actual
 * @returns {Promise<Object>} Tarea si tiene acceso, null si no
 */
async function getTaskWithAccessCheck(taskId, user) {
    const result = await executeQuery(`
        SELECT t.*, u.username as owner_username, au.username as assigned_username
        FROM tasks t
        LEFT JOIN users u ON t.user_id = u.id
        LEFT JOIN users au ON t.assigned_to = au.id
        WHERE t.id = $1 AND (
          t.user_id = $2 OR 
          t.assigned_to = $2 OR 
          $3 = 'admin'
        )
      `, [taskId, user.id, user.role]);

    return result.rows.length > 0 ? result.rows[0] : null;
}

/**
 * Registra cambios en tareas para auditoría
 * @param {string} action - Acción realizada
 * @param {Object} user - Usuario que realiza la acción
 * @param {string} taskId - ID de la tarea
 * @param {Object} oldData - Datos anteriores (para updates)
 * @param {Object} newData - Datos nuevos
 * @param {string} ip - IP del cliente
 */
function logTaskOperation(action, user, taskId, oldData, newData, ip) {
    const changes = {};

    if (oldData && newData) {
        // DETECTAR CAMBIOS
        for (const [key, newValue] of Object.entries(newData)) {
            if (oldData[key] !== newValue) {
                changes[key] = {
                    old: oldData[key],
                    new: newValue
                };
            }
        }
    }

    logResourceOperation(action, 'task', {
        resourceId: taskId,
        userId: user.id,
        ip: ip,
        changes: Object.keys(changes).length > 0 ? changes : newData,
        success: true
    });
}

router.use(authenticateToken);
router.use(validateSession);
// 200 REQUESTS POR USUARIO CADA 15 MIN
router.use(userRateLimit(200, 15 * 60 * 1000));

// OBTENER TODAS LAS TAREAS DEL USUARIO
router.get('/', getTasksValidation, async (req, res) => {
    try {
        // Verificar errores de validación
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({
                error: 'Parámetros de consulta inválidos',
                details: errors.array()
            });
        }

        const {
            status,
            priority,
            limit = 50,
            offset = 0,
            search,
            include_assigned = 'true'
        } = req.query;

        const clientIP = getClientIP(req);

        // CONSTRUIR CONSULTA DINÁMICA
        let queryConditions = ['(t.user_id = $1'];
        let queryParams = [req.user.id];
        let paramCounter = 2;

        // INCLUIR TAREAS ASIGNADAS AL USUARIO SI SE SOLICITA
        if (include_assigned === 'true') {
            queryConditions[0] += ' OR t.assigned_to = $1';
        }

        queryConditions[0] += ')';

        // SOLO ADMIN PUEDE VER TODAS LAS TAREAS
        if (req.user.role === 'admin') {
            // ADMIN VE TODAS LAS TAREAS
            queryConditions[0] = '1=1';
        }

        // FILTROS ADICIONALES
        if (status) {
            queryConditions.push(`t.status = ${paramCounter}`);
            queryParams.push(status);
            paramCounter++;
        }

        if (priority) {
            queryConditions.push(`t.priority = ${paramCounter}`);
            queryParams.push(priority);
            paramCounter++;
        }

        if (search) {
            const sanitizedSearch = sanitizeInput(search);
            queryConditions.push(`(t.title ILIKE ${paramCounter} OR t.description ILIKE ${paramCounter})`);
            queryParams.push(`%${sanitizedSearch}%`);
            paramCounter++;
        }

        // CONSTRUIR CONSULTA FINAL
        const whereClause = queryConditions.join(' AND ');

        const tasksQuery = `
          SELECT 
            t.id, t.title, t.description, t.status, t.priority, 
            t.due_date, t.is_private, t.created_at, t.updated_at, t.completed_at,
            u.username as owner_username,
            au.username as assigned_username,
            COUNT(*) OVER() as total_count
          FROM tasks t
          LEFT JOIN users u ON t.user_id = u.id
          LEFT JOIN users au ON t.assigned_to = au.id
          WHERE ${whereClause}
          ORDER BY 
            CASE t.priority 
              WHEN 'urgent' THEN 1 
              WHEN 'high' THEN 2 
              WHEN 'medium' THEN 3 
              WHEN 'low' THEN 4 
            END,
            t.created_at DESC
          LIMIT ${paramCounter} OFFSET ${paramCounter + 1}
        `;

        queryParams.push(parseInt(limit), parseInt(offset));

        const result = await executeQuery(tasksQuery, queryParams);

        const totalCount = result.rows.length > 0 ? parseInt(result.rows[0].total_count) : 0;

        // REMOVER TOTAL_COUNT DE LOS RESULTADOS
        const tasks = result.rows.map(row => {
            const {total_count, ...task} = row;
            return task;
        });

        res.json({
            tasks: tasks,
            pagination: {
                total: totalCount,
                limit: parseInt(limit),
                offset: parseInt(offset),
                pages: Math.ceil(totalCount / limit)
            },
            filters: {
                status,
                priority,
                search
            }
        });

    } catch (error) {
        logSecurityEvent('TASK_FETCH_ERROR', {
            userId: req.user.id,
            error: error.message,
            ip: getClientIP(req),
            severity: 'low'
        });

        res.status(500).json({
            error: 'Error obteniendo tareas',
            code: 'FETCH_TASKS_ERROR'
        });
    }
});

// OBTENER TAREA ESPECIFICA
router.get('/:id', param('id').isUUID(), async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({
                error: 'ID de tarea inválido',
                details: errors.array()
            });
        }

        const taskId = req.params.id;
        const task = await getTaskWithAccessCheck(taskId, req.user);

        if (!task) {
            logSecurityEvent('UNAUTHORIZED_TASK_ACCESS', {
                userId: req.user.id,
                taskId: taskId,
                ip: getClientIP(req),
                severity: 'medium'
            });

            return res.status(404).json({
                error: 'Tarea no encontrada o sin permisos',
                code: 'TASK_NOT_FOUND'
            });
        }

        res.json({task});

    } catch (error) {
        logSecurityEvent('TASK_GET_ERROR', {
            userId: req.user.id,
            taskId: req.params.id,
            error: error.message,
            ip: getClientIP(req),
            severity: 'low'
        });

        res.status(500).json({
            error: 'Error obteniendo tarea',
            code: 'GET_TASK_ERROR'
        });
    }
});

// CREAR NUEVA TAREA
router.post('/', taskCreationLimiter, createTaskValidation, async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({
                error: 'Datos de tarea inválidos',
                details: errors.array()
            });
        }

        const {
            title,
            description = null,
            priority = 'medium',
            status = 'pending',
            due_date = null,
            assigned_to = null,
            is_private = false
        } = req.body;

        const clientIP = getClientIP(req);

        // SANITIZAR ENTRADAS
        const sanitizedTitle = sanitizeInput(title);
        const sanitizedDescription = description ? sanitizeInput(description) : null;

        // VERIFICAR QUE EL USUARIO ASIGNADO EXISTE
        if (assigned_to) {
            const assigneeCheck = await executeQuery(
                'SELECT id, is_active FROM users WHERE id = $1',
                [assigned_to]
            );

            if (assigneeCheck.rows.length === 0 || !assigneeCheck.rows[0].is_active) {
                return res.status(400).json({
                    error: 'Usuario asignado no válido o inactivo',
                    code: 'INVALID_ASSIGNEE'
                });
            }
        }

        // CREAR TAREA EN TRANSACCION
        const queries = [
            {
                query: `
                  INSERT INTO tasks (
                    title, description, priority, status, due_date, 
                    user_id, assigned_to, is_private, created_ip
                  ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                  RETURNING id, title, description, priority, status, due_date, 
                           is_private, created_at, updated_at
                `,
                params: [
                    sanitizedTitle, sanitizedDescription, priority, status, due_date,
                    req.user.id, assigned_to, is_private, clientIP
                ]
            }
        ];

        const results = await executeTransaction(queries);
        const newTask = results[0].rows[0];

        // LOG DE AUDITORIA
        logTaskOperation('CREATE', req.user, newTask.id, null, newTask, clientIP);

        res.status(201).json({
            message: 'Tarea creada exitosamente',
            task: newTask
        });

    } catch (error) {
        logSecurityEvent('TASK_CREATION_ERROR', {
            userId: req.user.id,
            error: error.message,
            ip: getClientIP(req),
            severity: 'medium'
        });

        res.status(500).json({
            error: 'Error creando tarea',
            code: 'CREATE_TASK_ERROR'
        });
    }
});

// ACTUALIZAR TAREA
router.put('/:id', taskUpdateLimiter, updateTaskValidation, async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({
                error: 'Datos de actualización inválidos',
                details: errors.array()
            });
        }

        const taskId = req.params.id;
        const clientIP = getClientIP(req);

        // VERIFICAR ACCESO A LA TAREA
        const existingTask = await getTaskWithAccessCheck(taskId, req.user);
        if (!existingTask) {
            logSecurityEvent('UNAUTHORIZED_TASK_UPDATE', {
                userId: req.user.id,
                taskId: taskId,
                ip: clientIP,
                severity: 'high'
            });

            return res.status(404).json({
                error: 'Tarea no encontrada o sin permisos',
                code: 'TASK_NOT_FOUND'
            });
        }

        // PREPARAR CAMPOS PARA ACTUALIZACION
        const allowedFields = ['title', 'description', 'priority', 'status', 'due_date', 'assigned_to'];
        const updateFields = [];
        const updateValues = [];
        let paramCounter = 1;

        for (const field of allowedFields) {
            if (req.body.hasOwnProperty(field)) {
                let value = req.body[field];

                // SANITIZAR STRINGS
                if (typeof value === 'string') {
                    value = sanitizeInput(value);
                }

                updateFields.push(`${field} = ${paramCounter}`);
                updateValues.push(value);
                paramCounter++;
            }
        }

        // VERIFICAR USUARIO ASIGNADO SI SE CAMBIA
        if (req.body.assigned_to) {
            const assigneeCheck = await executeQuery(
                'SELECT id, is_active FROM users WHERE id = $1',
                [req.body.assigned_to]
            );

            if (assigneeCheck.rows.length === 0 || !assigneeCheck.rows[0].is_active) {
                return res.status(400).json({
                    error: 'Usuario asignado no válido o inactivo',
                    code: 'INVALID_ASSIGNEE'
                });
            }
        }

        if (updateFields.length === 0) {
            return res.status(400).json({
                error: 'No se especificaron campos para actualizar',
                code: 'NO_FIELDS_TO_UPDATE'
            });
        }

        // AGREGAR TIMESTAMP DE ACTUALIZACIÓN Y IP
        updateFields.push(`updated_at = CURRENT_TIMESTAMP`);
        updateFields.push(`updated_ip = ${paramCounter}`);
        updateValues.push(clientIP);
        paramCounter++;

        // MARCAR COMO COMPLETADA SI STATUS ES 'COMPLETED'
        if (req.body.status === 'completed' && existingTask.status !== 'completed') {
            updateFields.push(`completed_at = CURRENT_TIMESTAMP`);
        } else if (req.body.status !== 'completed' && existingTask.status === 'completed') {
            updateFields.push(`completed_at = NULL`);
        }

        // CONSTRUIR Y EJECUTAR QUERY
        const updateQuery = `
          UPDATE tasks 
          SET ${updateFields.join(', ')} 
          WHERE id = ${paramCounter}
          RETURNING id, title, description, priority, status, due_date, 
                   is_private, created_at, updated_at, completed_at
        `;
        updateValues.push(taskId);

        const result = await executeQuery(updateQuery, updateValues);
        const updatedTask = result.rows[0];

        // LOG DE AUDITORÍA CON CAMBIOS
        logTaskOperation('UPDATE', req.user, taskId, existingTask, updatedTask, clientIP);

        res.json({
            message: 'Tarea actualizada exitosamente',
            task: updatedTask
        });

    } catch (error) {
        logSecurityEvent('TASK_UPDATE_ERROR', {
            userId: req.user.id,
            taskId: req.params.id,
            error: error.message,
            ip: getClientIP(req),
            severity: 'medium'
        });

        res.status(500).json({
            error: 'Error actualizando tarea',
            code: 'UPDATE_TASK_ERROR'
        });
    }
});

// ELIMINAR TAREA
router.delete('/:id', param('id').isUUID(), async (req, res) => {
    try {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({
                error: 'ID de tarea inválido',
                details: errors.array()
            });
        }

        const taskId = req.params.id;
        const clientIP = getClientIP(req);

        const existingTask = await getTaskWithAccessCheck(taskId, req.user);
        if (!existingTask) {
            logSecurityEvent('UNAUTHORIZED_TASK_DELETE', {
                userId: req.user.id,
                taskId: taskId,
                ip: clientIP,
                severity: 'high'
            });

            return res.status(404).json({
                error: 'Tarea no encontrada o sin permisos',
                code: 'TASK_NOT_FOUND'
            });
        }

        // SOLO EL PROPIETARIO O ADMIN PUEDEN ELIMINAR
        if (existingTask.user_id !== req.user.id && req.user.role !== 'admin') {
            logSecurityEvent('UNAUTHORIZED_TASK_DELETE_ATTEMPT', {
                userId: req.user.id,
                taskId: taskId,
                taskOwnerId: existingTask.user_id,
                ip: clientIP,
                severity: 'high'
            });

            return res.status(403).json({
                error: 'Solo el propietario o admin pueden eliminar la tarea',
                code: 'DELETE_PERMISSION_DENIED'
            });
        }

        // ELIMINAR TAREA
        await executeQuery('DELETE FROM tasks WHERE id = $1', [taskId]);

        // LOG DE AUDITORIA
        logTaskOperation('DELETE', req.user, taskId, existingTask, null, clientIP);

        res.json({
            message: 'Tarea eliminada exitosamente'
        });

    } catch (error) {
        logSecurityEvent('TASK_DELETE_ERROR', {
            userId: req.user.id,
            taskId: req.params.id,
            error: error.message,
            ip: getClientIP(req),
            severity: 'medium'
        });

        res.status(500).json({
            error: 'Error eliminando tarea',
            code: 'DELETE_TASK_ERROR'
        });
    }
});

// OBTENER ESTADISTICAS DE TAREAS DEL USUARIO
router.get('/stats/summary', async (req, res) => {
    try {
        const userId = req.user.id;
        const includeAssigned = req.query.include_assigned === 'true';

        let whereCondition = 'user_id = $1';
        let queryParams = [userId];

        if (includeAssigned) {
            whereCondition = '(user_id = $1 OR assigned_to = $1)';
        }

        // Admin puede ver estadísticas globales
        if (req.user.role === 'admin' && req.query.global === 'true') {
            whereCondition = '1=1';
            queryParams = [];
        }

        const statsQuery = `
          SELECT 
            COUNT(*) as total_tasks,
            COUNT(CASE WHEN status = 'pending' THEN 1 END) as pending_tasks,
            COUNT(CASE WHEN status = 'in_progress' THEN 1 END) as in_progress_tasks,
            COUNT(CASE WHEN status = 'completed' THEN 1 END) as completed_tasks,
            COUNT(CASE WHEN status = 'cancelled' THEN 1 END) as cancelled_tasks,
            COUNT(CASE WHEN priority = 'urgent' THEN 1 END) as urgent_tasks,
            COUNT(CASE WHEN priority = 'high' THEN 1 END) as high_priority_tasks,
            COUNT(CASE WHEN due_date < CURRENT_DATE AND status NOT IN ('completed', 'cancelled') THEN 1 END) as overdue_tasks,
            COUNT(CASE WHEN due_date BETWEEN CURRENT_DATE AND CURRENT_DATE + INTERVAL '7 days' AND status NOT IN ('completed', 'cancelled') THEN 1 END) as due_soon_tasks
          FROM tasks 
          WHERE ${whereCondition}
        `;

        const result = await executeQuery(statsQuery, queryParams);
        const stats = result.rows[0];

        // CONVERTIR STRINGS A NUMEROS
        Object.keys(stats).forEach(key => {
            stats[key] = parseInt(stats[key]);
        });

        res.json({
            statistics: stats,
            generated_at: new Date().toISOString(),
            user_id: req.user.role === 'admin' && req.query.global === 'true' ? null : userId
        });

    } catch (error) {
        logSecurityEvent('TASK_STATS_ERROR', {
            userId: req.user.id,
            error: error.message,
            ip: getClientIP(req),
            severity: 'low'
        });

        res.status(500).json({
            error: 'Error obteniendo estadísticas',
            code: 'STATS_ERROR'
        });
    }
});

module.exports = router;