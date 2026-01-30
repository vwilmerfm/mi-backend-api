-- EXTENSIONES NECESARIAS PARA FUNCIONES DE SEGURIDAD
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- TABLA DE USUARIOS
CREATE TABLE users
(
    id                  UUID PRIMARY KEY         DEFAULT uuid_generate_v4(),
    username            VARCHAR(50) UNIQUE  NOT NULL,
    email               VARCHAR(255) UNIQUE NOT NULL,
    password_hash       VARCHAR(255)        NOT NULL,
    role                VARCHAR(20)              DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    is_active           BOOLEAN                  DEFAULT true,
    email_verified      BOOLEAN                  DEFAULT false,

    -- CAMPOS DE AUDITORIA
    created_at          TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    last_login          TIMESTAMP WITH TIME ZONE,
    login_attempts      INTEGER                  DEFAULT 0,
    locked_until        TIMESTAMP WITH TIME ZONE,

    -- CAMPOS DE SEGURIDAD ADICIONALES
    password_changed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    two_factor_enabled  BOOLEAN                  DEFAULT false,
    two_factor_secret   VARCHAR(32),

    -- METADATOS DE SEGURIDAD
    created_ip          INET,
    last_login_ip       INET,

    CONSTRAINT username_length CHECK (char_length(username) >= 3),
    CONSTRAINT email_format CHECK (email ~* '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'),
    CONSTRAINT password_not_empty CHECK (char_length(password_hash) > 0)
);

-- INDICES PARA OPTIMIZACION Y SEGURIDAD
CREATE INDEX idx_users_email ON users (email);
CREATE INDEX idx_users_username ON users (username);
CREATE INDEX idx_users_active ON users (is_active) WHERE is_active = true;
CREATE INDEX idx_users_locked ON users (locked_until) WHERE locked_until IS NOT NULL;

-- TABLA DE TAREAS
CREATE TABLE tasks
(
    id           UUID PRIMARY KEY         DEFAULT uuid_generate_v4(),
    title        VARCHAR(255) NOT NULL,
    description  TEXT,
    status       VARCHAR(20)              DEFAULT 'pending' CHECK (status IN ('pending', 'in_progress', 'completed', 'cancelled')),
    priority     VARCHAR(10)              DEFAULT 'medium' CHECK (priority IN ('low', 'medium', 'high', 'urgent')),
    due_date     TIMESTAMP WITH TIME ZONE,

    -- RELACION CON USUARIO (DUEÑO DE LA TAREA)
    user_id      UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    assigned_to  UUID         REFERENCES users (id) ON DELETE SET NULL,

    -- CAMPOS DE AUDITORIA
    created_at   TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at   TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP WITH TIME ZONE,

    -- CAMPOS DE SEGURIDAD
    is_private   BOOLEAN                  DEFAULT false,
    created_ip   INET,
    updated_ip   INET,

    CONSTRAINT title_not_empty CHECK (char_length(trim(title)) > 0),
    CONSTRAINT description_length CHECK (char_length(description) <= 5000)
);

-- INDICES PARA RENDIMIENTO
CREATE INDEX idx_tasks_user_id ON tasks (user_id);
CREATE INDEX idx_tasks_assigned_to ON tasks (assigned_to);
CREATE INDEX idx_tasks_status ON tasks (status);
CREATE INDEX idx_tasks_due_date ON tasks (due_date);
CREATE INDEX idx_tasks_created_at ON tasks (created_at);

-- TABLA DE TOKENS DE REFRESH (PARA JWT)
CREATE TABLE refresh_tokens
(
    id         UUID PRIMARY KEY         DEFAULT uuid_generate_v4(),
    token_hash VARCHAR(255)             NOT NULL UNIQUE,
    user_id    UUID                     NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    revoked_at TIMESTAMP WITH TIME ZONE,
    created_ip INET,
    user_agent TEXT,

    CONSTRAINT valid_expiration CHECK (expires_at > created_at)
);

-- INDICES PARA TOKENS
CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens (user_id);
CREATE INDEX idx_refresh_tokens_expires_at ON refresh_tokens (expires_at);
CREATE INDEX idx_refresh_tokens_token_hash ON refresh_tokens (token_hash);

-- TABLA DE LOGS DE AUDITORIA
CREATE TABLE audit_logs
(
    id            UUID PRIMARY KEY         DEFAULT uuid_generate_v4(),
    user_id       UUID         REFERENCES users (id) ON DELETE SET NULL,
    action        VARCHAR(100) NOT NULL,
    resource_type VARCHAR(50),
    resource_id   UUID,
    old_values    JSONB,
    new_values    JSONB,
    ip_address    INET,
    user_agent    TEXT,
    created_at    TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,

    -- INDICE PARA BUSQUEDAS POR FECHA Y USUARIO
    CONSTRAINT valid_action CHECK (char_length(action) > 0)
);

-- INDICES
CREATE INDEX idx_audit_logs_user_id ON audit_logs (user_id);
CREATE INDEX idx_audit_logs_action ON audit_logs (action);
CREATE INDEX idx_audit_logs_created_at ON audit_logs (created_at);
CREATE INDEX idx_audit_logs_resource ON audit_logs (resource_type, resource_id);

-- TABLA DE INTENTOS DE LOGIN FALLIDOS
CREATE TABLE failed_login_attempts
(
    id           UUID PRIMARY KEY         DEFAULT uuid_generate_v4(),
    email        VARCHAR(255),
    ip_address   INET NOT NULL,
    user_agent   TEXT,
    attempted_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT email_or_ip_required CHECK (email IS NOT NULL OR ip_address IS NOT NULL)
);

-- INDICES
CREATE INDEX idx_failed_login_ip ON failed_login_attempts (ip_address);
CREATE INDEX idx_failed_login_email ON failed_login_attempts (email);
CREATE INDEX idx_failed_login_attempted_at ON failed_login_attempts (attempted_at);

-- FUNCIONES DE AUDITORIA

-- FUNCION PARA ACTUALIZAR UPDATED_AT AUTOMATICAMENTE
CREATE OR REPLACE FUNCTION update_updated_at_column()
    RETURNS TRIGGER AS
$$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

-- TRIGGERS PARA ACTUALIZAR UPDATED_AT
CREATE TRIGGER update_users_updated_at
    BEFORE UPDATE
    ON users
    FOR EACH ROW
EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_tasks_updated_at
    BEFORE UPDATE
    ON tasks
    FOR EACH ROW
EXECUTE FUNCTION update_updated_at_column();

-- FUNCION PARA AUDITORIA AUTOMATICA DE CAMBIOS EN TAREAS
CREATE OR REPLACE FUNCTION audit_task_changes()
    RETURNS TRIGGER AS
$$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        INSERT INTO audit_logs (user_id, action, resource_type, resource_id, old_values, new_values, ip_address)
        VALUES (NEW.user_id,
                'UPDATE_TASK',
                'task',
                NEW.id,
                row_to_json(OLD),
                row_to_json(NEW),
                NEW.updated_ip);
        RETURN NEW;
    ELSIF TG_OP = 'DELETE' THEN
        INSERT INTO audit_logs (user_id, action, resource_type, resource_id, old_values, ip_address)
        VALUES (OLD.user_id,
                'DELETE_TASK',
                'task',
                OLD.id,
                row_to_json(OLD),
                OLD.updated_ip);
        RETURN OLD;
    ELSIF TG_OP = 'INSERT' THEN
        INSERT INTO audit_logs (user_id, action, resource_type, resource_id, new_values, ip_address)
        VALUES (NEW.user_id,
                'CREATE_TASK',
                'task',
                NEW.id,
                row_to_json(NEW),
                NEW.created_ip);
        RETURN NEW;
    END IF;
END;
$$ LANGUAGE plpgsql;

-- TRIGGER PARA AUDITORIA DE TAREAS
CREATE TRIGGER audit_tasks_trigger
    AFTER INSERT OR UPDATE OR DELETE
    ON tasks
    FOR EACH ROW
EXECUTE FUNCTION audit_task_changes();

-- POLÍTICAS DE SEGURIDAD RLS (ROW LEVEL SECURITY)

-- HABILITAR RLS EN TAREAS PARA QUE USUARIOS SOLO VEAN SUS PROPIAS TAREAS
ALTER TABLE tasks
    ENABLE ROW LEVEL SECURITY;

CREATE ROLE authenticated_user;

-- POLITICA: LOS USUARIOS SOLO PUEDEN VER SUS PROPIAS TAREAS O LAS ASIGNADAS A ELLOS

CREATE OR REPLACE FUNCTION current_user_id()
    RETURNS UUID AS
$$
BEGIN
    RETURN auth.uid();
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE POLICY user_tasks_policy ON tasks
    FOR ALL
    TO authenticated_user
    USING (user_id = current_user_id() OR assigned_to = current_user_id());

-- POLITICA: LOS ADMINISTRADORES PUEDEN VER TODAS LAS TAREAS

CREATE ROLE admin_user;

CREATE POLICY admin_tasks_policy ON tasks
    FOR ALL
    TO admin_user
    USING (true);

-- FUNCIONES DE LIMPIEZA AUTOMATICA

-- FUNCION PARA LIMPIAR TOKENS EXPIRADOS
CREATE OR REPLACE FUNCTION cleanup_expired_tokens()
    RETURNS INTEGER AS
$$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE
    FROM refresh_tokens
    WHERE expires_at < CURRENT_TIMESTAMP
       OR revoked_at IS NOT NULL;

    GET DIAGNOSTICS deleted_count = ROW_COUNT;

    INSERT INTO audit_logs (action, resource_type, new_values)
    VALUES ('CLEANUP_TOKENS', 'system', json_build_object('deleted_count', deleted_count));

    RETURN deleted_count;
END;
$$ LANGUAGE plpgsql;

-- FUNCION PARA LIMPIAR LOGS ANTIGUOS (MANTENER SOLO 60 DIAS)
CREATE OR REPLACE FUNCTION cleanup_old_audit_logs()
    RETURNS INTEGER AS
$$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE
    FROM audit_logs
    WHERE created_at < CURRENT_TIMESTAMP - INTERVAL '60 days';

    GET DIAGNOSTICS deleted_count = ROW_COUNT;

    RETURN deleted_count;
END;
$$ LANGUAGE plpgsql;

-- FUNCION PARA LIMPIAR INTENTOS DE LOGIN ANTIGUOS (MANTENER SOLO 30 DIAS)
CREATE OR REPLACE FUNCTION cleanup_old_failed_logins()
    RETURNS INTEGER AS
$$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE
    FROM failed_login_attempts
    WHERE attempted_at < CURRENT_TIMESTAMP - INTERVAL '30 days';

    GET DIAGNOSTICS deleted_count = ROW_COUNT;

    RETURN deleted_count;
END;
$$ LANGUAGE plpgsql;