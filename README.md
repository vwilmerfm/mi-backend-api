# BACKEND API EXPRESS

## Objetivos
- Configurar app Flutter con Firebase Authentication
- Crear API REST básica en Node.js con Express
- Integrar ambos componentes
- Automatizar verificación con CI/CD en GitHub Actions

---

## Parte 1: Backend con Node.js

### 1.1 Preparación del entorno
```bash
# Verificar instalaciones
node --version
npm --version
```

### 1.2 Crear el proyecto backend
```bash
# Crear carpeta del proyecto
mkdir mi-backend-api
cd mi-backend-api

# Inicializar proyecto npm
npm init -y

# Instalar dependencias
npm install express cors
```

### 1.3 Probar el servidor
```bash
# Ejecutar servidor
npm start

# Probar los endpoints
curl http://localhost:3000/saludo
```
