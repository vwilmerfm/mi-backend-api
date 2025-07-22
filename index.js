const express = require('express');
const cors = require('cors');

const app = express();
const PORT = 5000;

app.use(cors());
app.use(express.json());

// RUTAS

app.get('/', (req, res) => {
    res.json({mensaje: "Servidor funcionando correctamente"});
});

app.get('/saludo', (req, res) => {
    res.json({mensaje: "Hola desde el backend"});
});

app.get('/saludo-privado', (req, res) => {
    res.json({
        mensaje: "¡Hola usuario autenticado!",
        timestamp: new Date().toISOString()
    });
});

app.listen(PORT, () => {
    console.log(`Servidor ejecutándose en http://localhost:${PORT}`);
});

module.exports = app;