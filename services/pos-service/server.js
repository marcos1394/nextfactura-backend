// --- services/pos-service/server.js ---

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const sql = require('mssql');
const { createClient } = require('redis');
const crypto = require('crypto');
const uuidv4 = () => crypto.randomUUID();
const logger = require('./logger');
const cookieParser = require('cookie-parser');

const isOwnerOrSuperAdmin = (restaurant, user) =>
    Boolean(restaurant && user && (restaurant.userId === user.id || user.role === 'SuperAdmins'));

const sanitizeSqlDate = (val) => {
    const str = String(val || '').trim();
    return /^\d{4}-\d{2}-\d{2}$/.test(str) ? str : null;
};

const sanitizeSqlLiteral = (val) => String(val ?? '').replace(/'/g, "''");

const app = express();
app.use(cors());
app.use(express.json());
app.use(cookieParser());

// --- CONFIGURACIÓN DE REDIS (SUSCRIPTOR DE RESPUESTAS DEL AGENTE) ---
const redisClient = createClient({ url: process.env.REDIS_URL || 'redis://redis:6379' });
const subscriber = redisClient.duplicate();
const pendingRequests = new Map();

subscriber.connect().then(() => {
    console.log('[POS-Service] Conectado a Redis como suscriptor.');
    subscriber.subscribe('agent-responses', (message) => {
        try {
            const { correlationId, data, error } = JSON.parse(message);
            if (pendingRequests.has(correlationId)) {
                const { resolve, reject } = pendingRequests.get(correlationId);
                if (error) {
                    reject(new Error(error));
                } else {
                    resolve(data);
                }
                pendingRequests.delete(correlationId);
            }
        } catch (e) {
            console.error('[POS-Service] Error procesando mensaje de Redis:', e);
        }
    });
}).catch(err => console.error('[POS-Service] Error conectando a Redis:', err));

// --- CONEXIÓN DIRECTA A MS SQL SERVER (FALLBACK) ---
async function getConnectedPool(connectionConfig) {
    try {
        const pool = new sql.ConnectionPool({
            user: connectionConfig.user,
            password: connectionConfig.password,
            server: connectionConfig.host,
            database: connectionConfig.database,
            port: parseInt(connectionConfig.port || '1433', 10),
            options: { trustServerCertificate: true, encrypt: false },
            pool: { max: 10, min: 0, idleTimeoutMillis: 30000 },
            requestTimeout: 15000
        });
        await pool.connect();
        console.log(`[POS-Service] Conexión directa exitosa a ${connectionConfig.host}`);
        return pool;
    } catch (error) {
        console.error(`[POS-Service] Error al conectar directamente a la BD del POS:`, error.message);
        throw new Error('No se pudo establecer la conexión directa con la base de datos del restaurante.');
    }
}

// --- MIDDLEWARE DE AUTENTICACIÓN ---
const authenticateToken = async (req, res, next) => {
    logger.info(`[Auth-Token] Iniciando validación para la ruta: ${req.originalUrl}`);

    const tokenFromHeader = req.headers['authorization']?.split(' ')[1];
    const token = tokenFromHeader || req.cookies?.accessToken?.split(' ')[1];

    if (!token) {
        logger.warn(`[Auth-Token] ACCESO DENEGADO: No se encontró token.`);
        return res.status(401).json({ success: false, message: 'Token de acceso no proporcionado.' });
    }

    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.user = decoded;
        logger.info(`[Auth-Token] ÉXITO: Token verificado para el usuario ${decoded.id}`);
        return next();
    } catch (err) {
        logger.error(`[Auth-Token] ERROR: Verificación de token fallida.`, { errorName: err.name, errorMessage: err.message });
        if (err.name === 'TokenExpiredError') {
            return res.status(401).json({ success: false, message: 'Token de acceso expirado.' });
        }
        return res.status(403).json({ success: false, message: 'Token de acceso inválido.' });
    }
};

// --- HANDLER MAESTRO DE CONSULTAS (AGENT VS DIRECTO) ---
const dataQueryHandler = (query, queryType) => async (req, res) => {
    const { restaurantId } = req.params;
    
    try {
        const restaurantServiceUrl = process.env.RESTAURANT_SERVICE_URL || 'http://restaurant-service:4002';
        const resp = await fetch(`${restaurantServiceUrl}/internal/data/${restaurantId}`, {
            headers: { 'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY }
        });
        const restaurantData = await resp.json();

        if (!resp.ok || !restaurantData.success) {
            throw new Error('No se pudo obtener la información del restaurante o no está autorizado.');
        }
        const restaurant = restaurantData.restaurant;
        if (!isOwnerOrSuperAdmin(restaurant, req.user)) {
            return res.status(403).json({ success: false, message: 'No tienes permiso para acceder a este restaurante.' });
        }

        if (restaurant.connectionMethod === 'agent') {
            const correlationId = uuidv4();
            const commandPromise = new Promise((resolve, reject) => {
                pendingRequests.set(correlationId, { resolve, reject });
                setTimeout(() => {
                    if (pendingRequests.has(correlationId)) {
                        pendingRequests.delete(correlationId);
                        reject(new Error('Timeout: El agente no respondió.'));
                    }
                }, 30000);
            });

            await fetch(`http://connector-service:4006/internal/send-command`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    clientId: restaurantId,
                    command: `get_${queryType}`,
                    correlationId: correlationId,
                    data: { sql: query }
                })
            });

            const agentData = await commandPromise;
            res.status(200).json({ success: true, data: agentData });

        } else {
            let pool;
            try {
                pool = await getConnectedPool({
                    host: restaurant.connectionHost,
                    port: restaurant.connectionPort,
                    user: restaurant.connectionUser,
                    password: restaurant.connectionPassword,
                    database: restaurant.connectionDbName
                });
                const result = await pool.request().query(query);
                res.status(200).json({ success: true, data: result.recordset });
            } finally {
                if (pool) await pool.close();
            }
        }

    } catch (error) {
        console.error(`[POS-Service] Error fatal en la ruta ${req.path}:`, error);
        res.status(500).json({ success: false, message: error.message });
    }
};

app.get('/health', (req, res) => {
    res.status(200).json({ status: 'ok' });
});

app.post('/test-connection', authenticateToken, async (req, res) => {
    const { connectionData } = req.body;
    if (!connectionData) {
        return res.status(400).json({ success: false, message: 'Faltan datos de conexión.' });
    }
    
    let pool;
    try {
        pool = await getConnectedPool(connectionData);
        res.status(200).json({ success: true, message: 'Conexión con SoftRestaurant exitosa.' });
    } catch (error) {
        res.status(400).json({ success: false, message: error.message });
    } finally {
        if (pool) await pool.close();
    }
});

const formatDate = (date) => date.toISOString().split('T')[0];

// --- REPORTES ANALÍTICOS (INCLUYE CHEQUES CERRADOS Y ACTIVOS) ---
app.get('/reports/:restaurantId', authenticateToken, async (req, res) => {
    const { restaurantId } = req.params;
    const { reportType = 'sales', dateRange = 'Semana' } = req.query;
    const logPrefix = `[POS-Service /reports/${restaurantId}]`;

    logger.info(`${logPrefix} Petición recibida. Tipo: ${reportType}, Rango: ${dateRange}`);

    try {
        let dateFilter = '';
        const today = new Date();
        
        switch (dateRange) {
            case 'Hoy':
                dateFilter = `WHERE CAST(fecha AS DATE) = '${formatDate(today)}'`;
                break;
            case 'Ayer':
                const yesterday = new Date();
                yesterday.setDate(today.getDate() - 1);
                dateFilter = `WHERE CAST(fecha AS DATE) = '${formatDate(yesterday)}'`;
                break;
            case 'Mes':
                const firstDayOfMonth = new Date(today.getFullYear(), today.getMonth(), 1);
                const lastDayOfMonth = new Date(today.getFullYear(), today.getMonth() + 1, 0);
                dateFilter = `WHERE CAST(fecha AS DATE) BETWEEN '${formatDate(firstDayOfMonth)}' AND '${formatDate(lastDayOfMonth)}'`;
                break;
            case 'Semana':
            default:
                const sevenDaysAgo = new Date();
                sevenDaysAgo.setDate(today.getDate() - 6);
                dateFilter = `WHERE CAST(fecha AS DATE) BETWEEN '${formatDate(sevenDaysAgo)}' AND '${formatDate(today)}'`;
                break;
        }

        let query;
        switch (reportType) {
            case 'products':
                query = `
                    SELECT TOP 10 
                        ISNULL(p.descripcion, d.idproducto) as name, 
                        SUM(d.cantidad) as totalQuantity, 
                        SUM(d.precio * d.cantidad) as totalSales
                    FROM (
                        SELECT cd.folio, cd.idproducto, cd.cantidad, cd.precio, c.fecha 
                        FROM cheqdet cd JOIN cheques c ON cd.folio = c.folio
                        UNION ALL
                        SELECT tcd.folio, tcd.idproducto, tcd.cantidad, tcd.precio, tc.fecha 
                        FROM tempcheqdet tcd JOIN tempcheques tc ON tcd.folio = tc.folio
                    ) d
                    LEFT JOIN Productos p ON d.idproducto = p.idproducto
                    ${dateFilter}
                    GROUP BY ISNULL(p.descripcion, d.idproducto)
                    ORDER BY totalSales DESC`;
                break;
            
            case 'waiters':
                query = `
                    SELECT 
                        ISNULL(NULLIF(v.usuario, ''), 'Sin Asignar') as name, 
                        SUM(v.total) as totalSales, 
                        COUNT(v.folio) as totalTickets
                    FROM (
                        SELECT usuario, total, folio, fecha FROM cheques
                        UNION ALL
                        SELECT idmesero AS usuario, total, folio, fecha FROM tempcheques
                    ) v
                    ${dateFilter}
                    GROUP BY v.usuario
                    ORDER BY totalSales DESC`;
                break;
            
            case 'sales':
            default:
                query = `
                    SELECT CAST(fecha AS DATE) as date, SUM(total) as totalSales
                    FROM (
                        SELECT fecha, total FROM cheques
                        UNION ALL
                        SELECT fecha, total FROM tempcheques
                    ) v
                    ${dateFilter}
                    GROUP BY CAST(fecha AS DATE)
                    ORDER BY date ASC`;
                break;
        }
        
        const restaurantServiceUrl = process.env.RESTAURANT_SERVICE_URL || 'http://restaurant-service:4002';
        const resp = await fetch(`${restaurantServiceUrl}/internal/data/${restaurantId}`, {
            headers: { 'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY }
        });
        
        const restaurantData = await resp.json();
        if (!resp.ok || !restaurantData.success) {
            throw new Error('No se pudo obtener la información del restaurante.');
        }
        const restaurant = restaurantData.restaurant;
        if (!isOwnerOrSuperAdmin(restaurant, req.user)) {
            return res.status(403).json({ success: false, message: 'No tienes permiso para acceder a este restaurante.' });
        }

        let results;
        if (restaurant.connectionMethod === 'agent') {
            const correlationId = uuidv4();
            const commandPromise = new Promise((resolve, reject) => {
                pendingRequests.set(correlationId, { resolve, reject });
                setTimeout(() => {
                    if (pendingRequests.has(correlationId)) {
                        pendingRequests.delete(correlationId);
                        reject(new Error('Timeout: El agente no respondió al reporte.'));
                    }
                }, 30000);
            });

            await fetch(`http://connector-service:4006/internal/send-command`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    clientId: restaurantId,
                    command: `get_report_${reportType}`,
                    correlationId,
                    data: { sql: query }
                })
            });
            results = await commandPromise;
        } else {
            let pool;
            try {
                pool = await getConnectedPool({
                    host: restaurant.connectionHost,
                    port: restaurant.connectionPort,
                    user: restaurant.connectionUser,
                    password: restaurant.connectionPassword,
                    database: restaurant.connectionDbName
                });
                const result = await pool.request().query(query);
                results = result.recordset;
            } finally {
                if (pool) await pool.close();
            }
        }

        let reportData;
        if (reportType === 'sales') {
            const total = results.reduce((sum, row) => sum + (parseFloat(row.totalSales) || 0), 0);
            const transactions = results.length;
            const average = transactions > 0 ? total / transactions : 0;
            
            reportData = {
                kpis: { total, transactions, average, growth: 0 },
                chartData: results.map(row => ({
                    value: row.totalSales,
                    label: new Date(row.date).toLocaleDateString('es-MX', { day: '2-digit', month: 'short' }),
                    frontColor: '#10B981'
                })),
                lineData: results.map(row => ({
                    value: row.totalSales,
                    dataPointText: Number(row.totalSales).toFixed(0)
                })),
                tableData: results.map((row, index) => ({
                    id: index.toString(),
                    label: new Date(row.date).toLocaleDateString('es-MX', { weekday: 'long', day: 'numeric', month: 'long' }),
                    value: row.totalSales,
                    change: 0
                }))
            };
        } else {
            reportData = results;
        }
        
        logger.info(`${logPrefix} Reporte generado exitosamente.`);
        res.status(200).json({ success: true, data: reportData });

    } catch (error) {
        logger.error(`${logPrefix} Error fatal:`, error);
        res.status(500).json({ success: false, message: 'Error al generar el reporte.' });
    }
});

// ==========================================
// NUEVOS ENDPOINTS: MONITOR DASHBOARD EN VIVO
// ==========================================

// 1. Mapa de Mesas y Servicios Activos (Comedor vs Rápido / Domicilio)
app.get('/dashboard/:restaurantId/mesas', authenticateToken, dataQueryHandler(
    `SELECT 
        tc.folio,
        tc.numcheque,
        CASE 
            WHEN ar.descripcion = 'COMEDOR' THEN 'Mesa ' + NULLIF(tc.mesa, '')
            ELSE ISNULL(ar.descripcion, 'SERVICIO') + ' #' + CAST(tc.numcheque AS VARCHAR)
        END AS nombre_servicio,
        ISNULL(ar.descripcion, 'COMEDOR') AS area,
        ISNULL(tc.mesa, '') AS mesa_numero,
        CASE 
            WHEN tc.impreso = 1 THEN 'CUENTA'
            ELSE 'OCUPADA'
        END AS estado,
        tc.total,
        ISNULL(tc.nopersonas, 1) AS comensales,
        ISNULL(tc.idmesero, '') AS mesero,
        DATEDIFF(MINUTE, tc.fecha, GETDATE()) AS minutos_transcurridos,
        tc.fecha
    FROM tempcheques tc
    LEFT JOIN areasrestaurant ar ON tc.idarearestaurant = ar.idarearestaurant
    ORDER BY ar.descripcion ASC, tc.fecha DESC`,
    'dashboard_mesas'
));

// 2. Resumen de KPIs en Vivo (Venta total, cobrado, mesas activas)
app.get('/dashboard/:restaurantId/kpis', authenticateToken, dataQueryHandler(
    `SELECT 
        (ISNULL((SELECT SUM(total) FROM cheques), 0) + ISNULL((SELECT SUM(total) FROM tempcheques), 0)) AS ventas_totales,
        ISNULL((SELECT SUM(total) FROM cheques), 0) AS ventas_cobradas,
        ISNULL((SELECT SUM(total) FROM tempcheques), 0) AS ventas_en_curso,
        ((SELECT COUNT(*) FROM cheques) + (SELECT COUNT(*) FROM tempcheques)) AS ordenes_totales,
        (SELECT COUNT(*) FROM tempcheques WHERE idarearestaurant = '01') AS mesas_comedor_activas,
        (SELECT COUNT(*) FROM tempcheques WHERE idarearestaurant = '03') AS pedidos_rapido_activos`,
    'dashboard_kpis'
));

// 3. Corte de Caja y Arqueo del Turno Actual (Fondo + Efectivo - Retiros)
app.get('/dashboard/:restaurantId/corte', authenticateToken, dataQueryHandler(
    `SELECT TOP 1
        t.idturno,
        t.idestacion,
        ISNULL(t.cajero, '') AS cajero,
        t.apertura,
        ISNULL(t.fondo, 0) AS fondo_inicial,
        ISNULL((SELECT SUM(importe) FROM chequespagos WHERE idturno_cierre = t.idturno AND idformadepago = '12'), 0) AS ventas_efectivo,
        ISNULL((SELECT SUM(importe) FROM chequespagos WHERE idturno_cierre = t.idturno AND idformadepago = '13'), 0) AS ventas_tarjeta,
        ISNULL((SELECT SUM(importe) FROM movtoscaja WHERE idturno = t.idturno AND cancelado = 0), 0) AS total_retiros,
        (ISNULL(t.fondo, 0) + 
         ISNULL((SELECT SUM(importe) FROM chequespagos WHERE idturno_cierre = t.idturno AND idformadepago = '12'), 0) - 
         ISNULL((SELECT SUM(importe) FROM movtoscaja WHERE idturno = t.idturno AND cancelado = 0), 0)) AS efectivo_en_caja_esperado
    FROM turnos t
    WHERE t.cierre IS NULL
    ORDER BY t.idturno DESC`,
    'dashboard_corte'
));

// 4. Ranking de Productos Más Vendidos en Vivo (Cerrados + En Mesa)
app.get('/dashboard/:restaurantId/top-productos', authenticateToken, dataQueryHandler(
    `SELECT TOP 10
        d.idproducto,
        ISNULL(p.descripcion, d.idproducto) AS producto,
        SUM(d.cantidad) AS total_vendidos,
        SUM(d.cantidad * d.precio) AS total_dinero
    FROM (
        SELECT idproducto, cantidad, precio FROM cheqdet
        UNION ALL
        SELECT idproducto, cantidad, precio FROM tempcheqdet
    ) d
    LEFT JOIN productos p ON d.idproducto = p.idproducto
    GROUP BY d.idproducto, p.descripcion
    ORDER BY total_dinero DESC`,
    'dashboard_top_productos'
));

// 5. Desglose de Formas de Pago y Propinas
app.get('/dashboard/:restaurantId/formas-pago', authenticateToken, dataQueryHandler(
    `SELECT 
        cp.idformadepago, 
        ISNULL(fp.descripcion, cp.idformadepago) AS forma_pago, 
        COUNT(*) AS tickets_cobrados, 
        SUM(cp.importe) AS total_cobrado, 
        SUM(cp.propina) AS total_propinas 
    FROM chequespagos cp 
    LEFT JOIN formasdepago fp ON cp.idformadepago = fp.idformadepago 
    GROUP BY cp.idformadepago, fp.descripcion
    ORDER BY total_cobrado DESC`,
    'dashboard_formas_pago'
));

// ==========================================
// RUTAS DE CONSULTA DIRECTA (UNIFICADAS)
// ==========================================

// Catálogo de Productos
app.get('/query/:restaurantId/products', authenticateToken, dataQueryHandler(
    'SELECT [idproducto], [descripcion], [nombrecorto], [plu] FROM [dbo].[Productos] ORDER BY [descripcion] ASC', 
    'products'
));

// Cheques Unificados (Cuentas Cerradas + Mesas Abiertas)
app.get('/query/:restaurantId/cheques', authenticateToken, dataQueryHandler(
    `SELECT 'cerrado' AS estado, [totalbebidas], [totalalimentos], [totalsindescuento], [efectivo], [tarjeta], [total], [totalarticulos], [estacion], [idturno], [tipodeservicio], [orden], [cambio], [impreso], [pagado], [mesa], [nopersonas], [cierre], [fecha], [numcheque], [folio] 
     FROM [cheques]
     UNION ALL
     SELECT 'abierto' AS estado, [totalbebidas], [totalalimentos], [totalsindescuento], [efectivo], [tarjeta], [total], [totalarticulos], [estacion], [idturno], [tipodeservicio], [orden], [cambio], [impreso], [pagado], [mesa], [nopersonas], [cierre], [fecha], [numcheque], [folio] 
     FROM [tempcheques]
     ORDER BY [fecha] DESC`, 
    'cheques'
));

// Detalle de Comandas Unificado (Productos Cobrados + Consumo en Mesa)
app.get('/query/:restaurantId/cheqdet', authenticateToken, dataQueryHandler(
    `SELECT [movimiento], [idproducto], [precio], [cantidad], [hora], [procesado] FROM [cheqdet]
     UNION ALL
     SELECT [movimiento], [idproducto], [precio], [cantidad], [hora], [procesado] FROM [tempcheqdet]
     ORDER BY [hora] DESC`, 
    'cheqdet'
));

// Pagos y Propinas Unificados
app.get('/query/:restaurantId/chequespagos', authenticateToken, dataQueryHandler(
    `SELECT [folio], [idformadepago], [importe], [propina], [tipodecambio] FROM [chequespagos]
     UNION ALL
     SELECT [folio], [idformadepago], [importe], [propina], [tipodecambio] FROM [tempchequespagos]
     ORDER BY [folio] DESC`, 
    'chequespagos'
));

// Bitácora de Auditoría y Fraude
app.get('/query/:restaurantId/bitacora', authenticateToken, dataQueryHandler(
    'SELECT [fecha], [usuario], [evento], [valores], [estacion], [idempresa], [seriefolio], [numcheque], [usuariosolicita], [tipoalerta] FROM [bitacorasistema] ORDER BY [fecha] DESC', 
    'bitacora'
));

// Turnos y Cortes
app.get('/query/:restaurantId/turnos', authenticateToken, dataQueryHandler(
    `SELECT [idturno], [idturnointerno], [cajero], [idestacion], [fondo], [efectivo], [tarjeta], [apertura], [cierre], 
     CASE WHEN [cierre] IS NULL THEN 'TURNO ACTIVO' ELSE 'CERRADO' END AS [estado] 
     FROM [turnos] ORDER BY [idturno] DESC`, 
    'turnos'
));

app.get('/query/:restaurantId/declaracioncajero', authenticateToken, dataQueryHandler(
    'SELECT [idturno], [idformadepago], [importedeclarado] FROM [declaracioncajero] ORDER BY [importedeclarado] DESC', 
    'declaracioncajero'
));

app.get('/query/:restaurantId/estaciones', authenticateToken, dataQueryHandler(
    'SELECT [idestacion], [descripcion], [serie], [ip], [directoriorespaldo], [mensajespera], [rutatemoral], [PostLastOnline] FROM [estaciones]', 
    'estaciones'
));

// --- FUNCIÓN AUXILIAR PARA CONSULTAS AL POS (AGENTE O DIRECTO) ---
async function executePosQuery(restaurant, sqlQuery, queryType = 'query') {
    if (restaurant.connectionMethod === 'agent') {
        const correlationId = uuidv4();
        const commandPromise = new Promise((resolve, reject) => {
            pendingRequests.set(correlationId, { resolve, reject });
            setTimeout(() => {
                if (pendingRequests.has(correlationId)) {
                    pendingRequests.delete(correlationId);
                    reject(new Error(`Timeout en ${queryType}: El agente no respondió.`));
                }
            }, 25000);
        });

        await fetch(`http://connector-service:4006/internal/send-command`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                clientId: restaurant.id,
                command: `get_${queryType}`,
                correlationId: correlationId,
                data: { sql: sqlQuery }
            })
        });

        return await commandPromise;
    } else {
        let pool;
        try {
            pool = await getConnectedPool({
                host: restaurant.connectionHost,
                port: restaurant.connectionPort,
                user: restaurant.connectionUser,
                password: restaurant.connectionPassword,
                database: restaurant.connectionDbName
            });
            const result = await pool.request().query(sqlQuery);
            return result.recordset;
        } finally {
            if (pool) await pool.close();
        }
    }
}

// ==================================================================
// 1. MONITOR EN VIVO & CORTE COMPLETO (CUADRE EXACTO CON CORTE X/Z POS)
// ==================================================================
app.get('/dashboard/:restaurantId/corte-completo', authenticateToken, async (req, res) => {
    const { restaurantId } = req.params;

    try {
        const restaurantServiceUrl = process.env.RESTAURANT_SERVICE_URL || 'http://restaurant-service:4002';
        const resp = await fetch(`${restaurantServiceUrl}/internal/data/${restaurantId}`, {
            headers: { 'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY }
        });
        const restaurantData = await resp.json();

        if (!resp.ok || !restaurantData.success) {
            return res.status(404).json({ success: false, message: 'Restaurante no encontrado.' });
        }
        const restaurant = restaurantData.restaurant;
        if (!isOwnerOrSuperAdmin(restaurant, req.user)) {
            return res.status(403).json({ success: false, message: 'No tienes permiso para acceder a este restaurante.' });
        }

        // 1. SQL RESUMEN, CAJA Y AUDITORÍA GENERAL
        const sqlResumen = `
            DECLARE @t INT = (SELECT TOP 1 idturno FROM turnos ORDER BY idturno DESC);
            
            WITH C AS (
                -- Cheques cerrados del turno
                SELECT 
                    TRY_CAST(numcheque AS INT) AS f_num, 
                    CAST(total AS DECIMAL(12,2)) AS tot, 
                    CAST(totalalimentos AS DECIMAL(12,2)) AS ali, 
                    CAST(totalbebidas AS DECIMAL(12,2)) AS beb, 
                    CAST(totalotros AS DECIMAL(12,2)) AS otr, 
                    CAST(totalimpuesto1 AS DECIMAL(12,2)) AS iva, 
                    ISNULL(CAST(nopersonas AS INT), 1) AS pax, 
                    CAST(cancelado AS INT) AS can 
                FROM cheques 
                WHERE idturno = @t AND cancelado = 0
                
                UNION ALL 
                
                -- Cuentas del turno actual en tempcheques (incluye activas con idturno = 0)
                SELECT 
                    TRY_CAST(numcheque AS INT) AS f_num, 
                    CAST(total AS DECIMAL(12,2)), 
                    CAST(totalalimentos AS DECIMAL(12,2)), 
                    CAST(totalbebidas AS DECIMAL(12,2)), 
                    CAST(totalotros AS DECIMAL(12,2)), 
                    CAST(totalimpuesto1 AS DECIMAL(12,2)), 
                    ISNULL(CAST(nopersonas AS INT), 1), 
                    CAST(cancelado AS INT) 
                FROM tempcheques
                WHERE (idturno = @t OR idturno = 0 OR idturno IS NULL) AND cancelado = 0
            ),
            PagosTurno AS (
                -- Pagos en cheques cerrados
                SELECT 
                    cp.idformadepago,
                    CAST(cp.importe AS DECIMAL(12,2)) AS importe,
                    CAST(ISNULL(cp.propina, 0) AS DECIMAL(12,2)) AS propina,
                    ISNULL(fp.tipo, 1) AS tipo_fp
                FROM chequespagos cp
                LEFT JOIN formasdepago fp ON cp.idformadepago = fp.idformadepago
                WHERE cp.idturno_cierre = @t OR cp.folio IN (SELECT folio FROM cheques WHERE idturno = @t AND cancelado = 0)

                UNION ALL

                -- Pagos en cuentas del turno en curso (tempchequespagos)
                SELECT 
                    tcp.idformadepago,
                    CAST(tcp.importe AS DECIMAL(12,2)) AS importe,
                    CAST(ISNULL(tcp.propina, 0) AS DECIMAL(12,2)) AS propina,
                    ISNULL(fp.tipo, 1) AS tipo_fp
                FROM tempchequespagos tcp
                INNER JOIN tempcheques tc ON tcp.folio = tc.folio
                LEFT JOIN formasdepago fp ON tcp.idformadepago = fp.idformadepago
                WHERE (tc.idturno = @t OR tc.idturno = 0 OR tc.idturno IS NULL) AND tc.cancelado = 0
            ),
            AuditoriaCuentas AS (
                SELECT 
                    CAST(ISNULL(cancelado, 0) AS INT) AS cancelado,
                    CAST(ISNULL(impresiones, 0) AS INT) AS impresiones,
                    CAST(ISNULL(reabiertas, 0) AS INT) AS reabiertas
                FROM cheques
                WHERE idturno = @t

                UNION ALL

                SELECT 
                    CAST(ISNULL(cancelado, 0) AS INT) AS cancelado,
                    CAST(ISNULL(impresiones, 0) AS INT) AS impresiones,
                    CAST(ISNULL(reabiertas, 0) AS INT) AS reabiertas
                FROM tempcheques
                WHERE (idturno = @t OR idturno = 0 OR idturno IS NULL)
            ),
            AuditoriaProductosCancelados AS (
                SELECT 
                    CAST(ISNULL(cantidad, 1) AS DECIMAL(12,2)) AS cantidad,
                    CAST(ISNULL(cantidad, 1) * ISNULL(precio, 0) AS DECIMAL(12,2)) AS importe
                FROM cancela
                WHERE TRY_CAST(idturno_cierre AS INT) = @t

                UNION ALL

                SELECT 
                    CAST(ISNULL(cantidad, 1) AS DECIMAL(12,2)) AS cantidad,
                    CAST(ISNULL(cantidad, 1) * ISNULL(precio, 0) AS DECIMAL(12,2)) AS importe
                FROM tempcancela
            )
            SELECT 
                @t AS idturno, 
                (SELECT TOP 1 CASE WHEN cierre IS NULL THEN 'ABIERTO' ELSE 'CERRADO' END FROM turnos WHERE idturno = @t) AS estado,
                (SELECT TOP 1 CONVERT(VARCHAR(25), apertura, 120) FROM turnos WHERE idturno = @t) AS apertura,
                (SELECT TOP 1 CONVERT(VARCHAR(25), cierre, 120) FROM turnos WHERE idturno = @t) AS cierre,
                (SELECT TOP 1 ISNULL(NULLIF(LTRIM(RTRIM(cajero)), ''), 'Cajero Principal') FROM turnos WHERE idturno = @t) AS cajero, 
                (SELECT TOP 1 ISNULL(fondo, 0) FROM turnos WHERE idturno = @t) AS fondo, 
                ISNULL(SUM(tot), 0) AS venta, 
                COUNT(f_num) AS ordenes, 
                ISNULL(SUM(pax), 0) AS pax, 
                ISNULL(SUM(tot) / NULLIF(COUNT(f_num), 0), 0) AS ticket_prom, 
                (SELECT COUNT(*) FROM tempcheques WHERE ISNULL(pagado, 0) = 0 AND ISNULL(cancelado, 0) = 0 AND (idturno = @t OR idturno = 0 OR idturno IS NULL)) AS mesas_vivas, 
                ISNULL(SUM(ali), 0) AS ali, 
                ISNULL(SUM(beb), 0) AS beb, 
                ISNULL(SUM(otr), 0) AS otr, 
                ISNULL(SUM(iva), 0) AS iva, 
                ISNULL((SELECT SUM(importe) FROM PagosTurno WHERE tipo_fp = 1), 0) AS efec, 
                ISNULL((SELECT SUM(importe) FROM PagosTurno WHERE tipo_fp = 2), 0) AS tarj, 
                ISNULL((SELECT SUM(importe) FROM PagosTurno WHERE tipo_fp NOT IN (1, 2)), 0) AS otros_pagos,
                ISNULL((SELECT SUM(propina) FROM PagosTurno), 0) AS propinas_cobradas,
                ISNULL((SELECT SUM(importe) FROM movtoscaja WHERE idturno = @t AND tipo = 1 AND ISNULL(pagodepropina, 0) = 0 AND cancelado = 0), 0) AS ret, 
                ISNULL((SELECT SUM(importe) FROM movtoscaja WHERE idturno = @t AND tipo = 1 AND ISNULL(pagodepropina, 0) = 1 AND cancelado = 0), 0) AS prop_pagadas,
                ISNULL((SELECT SUM(importe) FROM movtoscaja WHERE idturno = @t AND tipo = 0 AND cancelado = 0), 0) AS dep, 
                ISNULL((SELECT SUM(importedeclarado) FROM declaracioncajero WHERE idturno = @t AND idformadepago IN ('12', 'EF', '08', '10')), 0) AS dec_efec,
                ISNULL((SELECT SUM(importedeclarado) FROM declaracioncajero WHERE idturno = @t AND idformadepago NOT IN ('12', 'EF', '08', '10')), 0) AS dec_tarj,
                ISNULL((SELECT SUM(importedeclarado) FROM declaracioncajero WHERE idturno = @t), 0) AS dec_tot,
                ISNULL(MIN(f_num), 0) AS fol_ini, 
                ISNULL(MAX(f_num), 0) AS fol_fin, 
                ISNULL((SELECT SUM(CASE WHEN cancelado = 1 THEN 1 ELSE 0 END) FROM AuditoriaCuentas), 0) AS canceladas,
                ISNULL((SELECT SUM(CASE WHEN impresiones > 1 THEN impresiones - 1 ELSE 0 END) FROM AuditoriaCuentas), 0) AS reimpresiones,
                ISNULL((SELECT SUM(reabiertas) FROM AuditoriaCuentas), 0) AS reaperturas,
                ISNULL((SELECT SUM(cantidad) FROM AuditoriaProductosCancelados), 0) AS prod_cancelados,
                ISNULL((SELECT SUM(importe) FROM AuditoriaProductosCancelados), 0) AS prod_cancelados_monto
            FROM C;
        `;

        // 2. SQL FORMAS DE PAGO (CHEQUESPAGOS + TEMPCHEQUESPAGOS), CANALES Y PERSONAL
        const sqlPagosServicios = `
            DECLARE @t INT = (SELECT TOP 1 idturno FROM turnos ORDER BY idturno DESC);
            
            -- FORMAS DE PAGO CONSOLIDADAS
            SELECT 
                'FORMA_PAGO' AS s, 
                p_all.forma AS c, 
                COUNT(*) AS tk, 
                SUM(p_all.importe) AS tot, 
                SUM(p_all.propina) AS pr 
            FROM (
                SELECT 
                    ISNULL(fp.descripcion, cp.idformadepago) AS forma,
                    cp.importe,
                    ISNULL(cp.propina, 0) AS propina
                FROM chequespagos cp 
                LEFT JOIN formasdepago fp ON cp.idformadepago = fp.idformadepago 
                WHERE cp.idturno_cierre = @t OR cp.folio IN (SELECT folio FROM cheques WHERE idturno = @t AND cancelado = 0)

                UNION ALL

                SELECT 
                    ISNULL(fp.descripcion, tcp.idformadepago) AS forma,
                    tcp.importe,
                    ISNULL(tcp.propina, 0) AS propina
                FROM tempchequespagos tcp
                INNER JOIN tempcheques tc ON tcp.folio = tc.folio
                LEFT JOIN formasdepago fp ON tcp.idformadepago = fp.idformadepago
                WHERE (tc.idturno = @t OR tc.idturno = 0 OR tc.idturno IS NULL) AND tc.cancelado = 0
            ) p_all
            GROUP BY p_all.forma

            UNION ALL 

            -- CANALES DE SERVICIO (1 = Comedor, 2 = Domicilio, 3 = Rápido)
            SELECT 
                'TIPO_SERVICIO', 
                CASE 
                    WHEN s.tipo = 1 THEN 'Comedor' 
                    WHEN s.tipo = 2 THEN 'Domicilio' 
                    WHEN s.tipo = 3 THEN 'Rápido' 
                    ELSE 'Rápido' 
                END, 
                COUNT(*), 
                SUM(s.total), 
                0 
            FROM (
                SELECT CAST(ISNULL(tipodeservicio, 3) AS INT) AS tipo, total FROM cheques WHERE idturno = @t AND cancelado = 0
                UNION ALL 
                SELECT CAST(ISNULL(tipodeservicio, 3) AS INT) AS tipo, total FROM tempcheques WHERE (idturno = @t OR idturno = 0 OR idturno IS NULL) AND cancelado = 0
            ) s 
            GROUP BY s.tipo

            UNION ALL 

            -- TOP PERSONAL (Con nombre real de la tabla meseros)
            SELECT 
                'TOP_MESEROS', 
                CASE 
                    WHEN v.idmesero IS NULL OR LTRIM(RTRIM(CAST(v.idmesero AS VARCHAR(50)))) = '' THEN 'Caja / Mostrador'
                    ELSE ISNULL(NULLIF(LTRIM(RTRIM(m.nombre)), ''), 'Mesero ' + LTRIM(RTRIM(CAST(v.idmesero AS VARCHAR(50)))))
                END, 
                COUNT(*), 
                SUM(v.total), 
                0 
            FROM (
                SELECT idmesero, total FROM cheques WHERE idturno = @t AND cancelado = 0
                UNION ALL 
                SELECT idmesero, total FROM tempcheques WHERE (idturno = @t OR idturno = 0 OR idturno IS NULL) AND cancelado = 0
            ) v 
            LEFT JOIN meseros m ON LTRIM(RTRIM(CAST(v.idmesero AS VARCHAR(50)))) = LTRIM(RTRIM(CAST(m.idmesero AS VARCHAR(50))))
            GROUP BY v.idmesero, m.nombre;
        `;

        // 3. SQL PRODUCTOS Y GRUPOS EN CONSUMO ACTIVO Y CERRADOS
        const sqlProductos = `
            DECLARE @t INT = (SELECT TOP 1 idturno FROM turnos ORDER BY idturno DESC); 
            WITH D AS (
                SELECT cd.idproducto, cd.cantidad, cd.precio 
                FROM cheqdet cd 
                JOIN cheques c ON cd.foliodet = c.folio 
                WHERE c.idturno = @t AND c.cancelado = 0
                UNION ALL 
                SELECT tcd.idproducto, tcd.cantidad, tcd.precio 
                FROM tempcheqdet tcd 
                JOIN tempcheques tc ON tcd.foliodet = tc.folio
                WHERE (tc.idturno = @t OR tc.idturno = 0 OR tc.idturno IS NULL) AND tc.cancelado = 0
            ) 
            SELECT 
                ISNULL(g.descripcion, 'GENERAL') AS grupo, 
                p.idproducto AS codigo, 
                ISNULL(p.descripcion, d.idproducto) AS producto, 
                SUM(d.cantidad) AS piezas, 
                SUM(d.cantidad * d.precio) AS total 
            FROM D d 
            LEFT JOIN productos p ON d.idproducto = p.idproducto 
            LEFT JOIN grupos g ON p.idgrupo = g.idgrupo 
            GROUP BY g.descripcion, p.idproducto, p.descripcion, d.idproducto 
            ORDER BY total DESC;
        `;

        const [resumenRaw, pagosRaw, productosRaw] = await Promise.all([
            executePosQuery(restaurant, sqlResumen, 'corte_resumen'),
            executePosQuery(restaurant, sqlPagosServicios, 'corte_pagos'),
            executePosQuery(restaurant, sqlProductos, 'corte_productos')
        ]);

        const k = resumenRaw?.[0] || {};
        const pagosRows = pagosRaw || [];
        const prodRows = productosRaw || [];

        const fondo = Number(k.fondo || 0);
        const efec = Number(k.efec || 0);
        const tarj = Number(k.tarj || 0);
        const otrosPagos = Number(k.otros_pagos || 0);
        const dep = Number(k.dep || 0);
        const ret = Number(k.ret || 0);
        const propPagadas = Number(k.prop_pagadas || 0);
        const totVenta = Number(k.venta || 0);
        const folioIni = Number(k.fol_ini || 0);
        const folioFin = Number(k.fol_fin || 0);

        const efectivoFinal = Number((fondo + efec + dep - ret - propPagadas).toFixed(2));
        const saldoFinal = Number((efectivoFinal + tarj + otrosPagos).toFixed(2));

        const formasPago = pagosRows.filter(x => x.s === 'FORMA_PAGO').map(x => ({
            forma: x.c,
            tickets: x.tk,
            total: Number(x.tot || 0),
            propina: Number(x.pr || 0)
        }));

        const tiposServicio = pagosRows.filter(x => x.s === 'TIPO_SERVICIO').map(x => ({
            servicio: x.c,
            tickets: x.tk,
            total: Number(x.tot || 0),
            porcentaje: Number(((Number(x.tot || 0) / (totVenta || 1)) * 100).toFixed(1))
        }));

        const topMeseros = pagosRows.filter(x => x.s === 'TOP_MESEROS').map(x => ({
            mesero: x.c,
            tickets: x.tk,
            total: Number(x.tot || 0)
        })).sort((a, b) => b.total - a.total);

        const gruposMap = {};
        let totPzas = 0;
        let totDinero = 0;

        prodRows.forEach(p => {
            const pz = Number(p.piezas || 0);
            const tt = Number(p.total || 0);
            totPzas += pz;
            totDinero += tt;
            gruposMap[p.grupo] = (gruposMap[p.grupo] || 0) + tt;
        });

        const gruposList = Object.keys(gruposMap)
            .map(g => ({ grupo: g, total: gruposMap[g] }))
            .sort((a, b) => b.total - a.total);

        const cuentasCanceladas = Number(k.canceladas || 0);
        const productosCancelados = Number(k.prod_cancelados || 0);
        const productosCanceladosMonto = Number(k.prod_cancelados_monto || 0);
        const reimpresiones = Number(k.reimpresiones || 0);
        const reaperturas = Number(k.reaperturas || 0);

        const corteData = {
            resumen: {
                idturno: k.idturno,
                estado: k.estado || 'ABIERTO',
                apertura: k.apertura || null,
                cierre: k.cierre || null,
                cajero: k.cajero || 'Cajero Principal',
                ventas_turno: totVenta,
                ordenes_turno: Number(k.ordenes || 0),
                comensales: Number(k.pax || 0),
                ticket_promedio: Number(k.ticket_prom || 0),
                mesas_activas: Number(k.mesas_vivas || 0),
                folio_inicial: folioIni,
                folio_final: folioFin
            },
            caja: {
                fondo_inicial: fondo,
                ventas_efectivo: efec,
                ventas_tarjeta: tarj,
                depositos: dep,
                retiros: ret,
                propinas_pagadas: propPagadas,
                saldo_final: saldoFinal,
                efectivo_final: efectivoFinal,
                declarado: {
                    efectivo: Number(k.dec_efec || 0),
                    tarjeta: Number(k.dec_tarj || 0),
                    total: Number(k.dec_tot || 0)
                }
            },
            categorias: {
                alimentos: Number(k.ali || 0),
                bebidas: Number(k.beb || 0),
                otros: Number(k.otr || 0),
                iva_incluido: Number(k.iva || 0),
                venta_turno: totVenta
            },
            tipos_servicio: tiposServicio,
            formas_pago: formasPago,
            top_meseros: topMeseros,
            cuentas: {
                folio_inicial: folioIni,
                folio_final: folioFin,
                total: Number(k.ordenes || 0),
                canceladas: cuentasCanceladas,
                productos_cancelados: productosCancelados,
                productos_cancelados_monto: productosCanceladosMonto,
                reimpresiones: reimpresiones,
                reaperturas: reaperturas,
                comensales: Number(k.pax || 0),
                propinas: propPagadas
            },
            productos: {
                total_unidades: totPzas,
                total_dinero: totDinero,
                items: prodRows.slice(0, 10).map(p => ({
                    codigo: p.codigo,
                    producto: p.producto,
                    grupo: p.grupo,
                    piezas: Number(p.piezas || 0),
                    total: Number(p.total || 0)
                })),
                grupos: gruposList
            },
            alertas: {
                eventos_turno: cuentasCanceladas + productosCancelados + reimpresiones + reaperturas
            }
        };

        res.status(200).json({ success: true, data: corteData });

    } catch (error) {
        console.error('[POS-Service] Error generando corte completo:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ==================================================================
// STREAMING SSE: EVENTOS EN TIEMPO REAL DESDE EL AGENTE
// ==================================================================
app.get('/dashboard/:restaurantId/stream', async (req, res) => {
    const { restaurantId } = req.params;

    // Configuración obligatoria de cabeceras Server-Sent Events (SSE)
    res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache, no-transform',
        'Connection': 'keep-alive',
        'Access-Control-Allow-Origin': '*'
    });
    res.flushHeaders();

    // Cliente Redis dedicado para suscripción
    const subscriber = redisClient.duplicate();
    await subscriber.connect();

    const channel = `pos:events:${restaurantId}`;
    console.log(`[POS-Stream] Cliente conectado al flujo en vivo del restaurante: ${restaurantId}`);

    // Enviar evento de bienvenida
    res.write(`data: ${JSON.stringify({ event: 'connected', message: 'Stream activo' })}\n\n`);

    // Escuchar eventos emitidos por connector-service
    await subscriber.subscribe(channel, (message) => {
        res.write(`data: ${message}\n\n`);
    });

    // Mantener la conexión activa evitando timeouts de proxies/Cloudflare
    const pingInterval = setInterval(() => {
        res.write(': heartbeat\n\n');
    }, 25000);

    req.on('close', async () => {
        console.log(`[POS-Stream] Cliente desconectado del stream: ${restaurantId}`);
        clearInterval(pingInterval);
        try {
            await subscriber.unsubscribe(channel);
            await subscriber.quit();
        } catch (_) {}
    });
});


// ==================================================================
// MESAS Y CUENTAS DEL TURNO (/mesas-turno)
// ==================================================================
app.get('/dashboard/:restaurantId/mesas-turno', authenticateToken, async (req, res) => {
    const { restaurantId } = req.params;

    try {
        const restaurantServiceUrl = process.env.RESTAURANT_SERVICE_URL || 'http://restaurant-service:4002';
        const resp = await fetch(`${restaurantServiceUrl}/internal/data/${restaurantId}`, {
            headers: { 'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY }
        });
        const restaurantData = await resp.json();

        if (!resp.ok || !restaurantData.success) {
            return res.status(404).json({ success: false, message: 'Restaurante no encontrado.' });
        }
        const restaurant = restaurantData.restaurant;
        if (!isOwnerOrSuperAdmin(restaurant, req.user)) {
            return res.status(403).json({ success: false, message: 'No tienes permiso para acceder a este restaurante.' });
        }

        const sql = `
            DECLARE @turno INT = (SELECT TOP 1 idturno FROM turnos ORDER BY idturno DESC);

            -- 1. ACTIVAS: Cuentas en tempcheques que NO han sido pagadas ni canceladas
            SELECT
                'ACTIVAS' AS tab,
                CAST(tc.folio AS VARCHAR(50)) AS folio,
                CAST(tc.numcheque AS VARCHAR(50)) AS numcheque,
                CASE 
                    WHEN tc.tipodeservicio = 2 THEN 'Domicilio'
                    WHEN tc.mesa IS NULL OR LTRIM(RTRIM(CAST(tc.mesa AS VARCHAR(50)))) = '' THEN 'Mostrador'
                    ELSE LTRIM(RTRIM(CAST(tc.mesa AS VARCHAR(50))))
                END AS mesa,
                CASE 
                    WHEN tc.idmesero IS NULL OR LTRIM(RTRIM(CAST(tc.idmesero AS VARCHAR(50)))) = '' THEN 'Caja' 
                    ELSE ISNULL(NULLIF(LTRIM(RTRIM(m.nombre)), ''), 'Mesero ' + LTRIM(RTRIM(CAST(tc.idmesero AS VARCHAR(50))))) 
                END AS mesero,
                CASE 
                    WHEN tc.tipodeservicio = 1 THEN 'Comedor' 
                    WHEN tc.tipodeservicio = 2 THEN 'Domicilio' 
                    WHEN tc.tipodeservicio = 3 THEN 'Rápido' 
                    ELSE 'Rápido' 
                END AS tipo_servicio,
                tc.fecha,
                CAST(tc.total AS DECIMAL(12,2)) AS total,
                ISNULL(tc.nopersonas, 1) AS nopersonas,
                CASE WHEN tc.impreso = 1 THEN 'PIDIÓ CUENTA' ELSE 'ABIERTA' END AS estado
            FROM tempcheques tc
            LEFT JOIN meseros m ON LTRIM(RTRIM(CAST(tc.idmesero AS VARCHAR(50)))) = LTRIM(RTRIM(CAST(m.idmesero AS VARCHAR(50))))
            WHERE ISNULL(tc.pagado, 0) = 0 
              AND ISNULL(tc.cancelado, 0) = 0
              AND (tc.idturno = @turno OR tc.idturno = 0 OR tc.idturno IS NULL)

            UNION ALL

            -- 2. HISTORIAL (TURNO EN CURSO): Cuentas en tempcheques que YA fueron cobradas o canceladas
            SELECT
                'HISTORIAL' AS tab,
                CAST(tc.folio AS VARCHAR(50)) AS folio,
                CAST(tc.numcheque AS VARCHAR(50)) AS numcheque,
                CASE 
                    WHEN tc.tipodeservicio = 2 THEN 'Domicilio'
                    WHEN tc.mesa IS NULL OR LTRIM(RTRIM(CAST(tc.mesa AS VARCHAR(50)))) = '' THEN 'Mostrador'
                    ELSE LTRIM(RTRIM(CAST(tc.mesa AS VARCHAR(50))))
                END AS mesa,
                CASE 
                    WHEN tc.idmesero IS NULL OR LTRIM(RTRIM(CAST(tc.idmesero AS VARCHAR(50)))) = '' THEN 'Caja' 
                    ELSE ISNULL(NULLIF(LTRIM(RTRIM(m.nombre)), ''), 'Mesero ' + LTRIM(RTRIM(CAST(tc.idmesero AS VARCHAR(50))))) 
                END AS mesero,
                CASE 
                    WHEN tc.tipodeservicio = 1 THEN 'Comedor' 
                    WHEN tc.tipodeservicio = 2 THEN 'Domicilio' 
                    WHEN tc.tipodeservicio = 3 THEN 'Rápido' 
                    ELSE 'Rápido' 
                END AS tipo_servicio,
                tc.fecha,
                CAST(tc.total AS DECIMAL(12,2)) AS total,
                ISNULL(tc.nopersonas, 1) AS nopersonas,
                CASE WHEN tc.cancelado = 1 THEN 'CANCELADA' ELSE 'COBRADA' END AS estado
            FROM tempcheques tc
            LEFT JOIN meseros m ON LTRIM(RTRIM(CAST(tc.idmesero AS VARCHAR(50)))) = LTRIM(RTRIM(CAST(m.idmesero AS VARCHAR(50))))
            WHERE (ISNULL(tc.pagado, 0) = 1 OR ISNULL(tc.cancelado, 0) = 1)
              AND (tc.idturno = @turno OR tc.idturno = 0 OR tc.idturno IS NULL)

            UNION ALL

            -- 3. HISTORIAL (CERRADAS EN TABLA CHEQUES DEL MISMO TURNO)
            SELECT
                'HISTORIAL' AS tab,
                CAST(c.folio AS VARCHAR(50)) AS folio,
                CAST(c.numcheque AS VARCHAR(50)) AS numcheque,
                CASE 
                    WHEN c.tipodeservicio = 2 THEN 'Domicilio'
                    WHEN c.mesa IS NULL OR LTRIM(RTRIM(CAST(c.mesa AS VARCHAR(50)))) = '' THEN 'Mostrador'
                    ELSE LTRIM(RTRIM(CAST(c.mesa AS VARCHAR(50))))
                END AS mesa,
                CASE 
                    WHEN c.idmesero IS NULL OR LTRIM(RTRIM(CAST(c.idmesero AS VARCHAR(50)))) = '' THEN 'Caja' 
                    ELSE ISNULL(NULLIF(LTRIM(RTRIM(m.nombre)), ''), 'Mesero ' + LTRIM(RTRIM(CAST(c.idmesero AS VARCHAR(50))))) 
                END AS mesero,
                CASE 
                    WHEN c.tipodeservicio = 1 THEN 'Comedor' 
                    WHEN c.tipodeservicio = 2 THEN 'Domicilio' 
                    WHEN c.tipodeservicio = 3 THEN 'Rápido' 
                    ELSE 'Rápido' 
                END AS tipo_servicio,
                c.fecha,
                CAST(c.total AS DECIMAL(12,2)) AS total,
                ISNULL(c.nopersonas, 1) AS nopersonas,
                CASE WHEN c.cancelado = 1 THEN 'CANCELADA' ELSE 'COBRADA' END AS estado
            FROM cheques c
            LEFT JOIN meseros m ON LTRIM(RTRIM(CAST(c.idmesero AS VARCHAR(50)))) = LTRIM(RTRIM(CAST(m.idmesero AS VARCHAR(50))))
            WHERE c.idturno = @turno
            ORDER BY tab ASC, fecha DESC;
        `;

        const rows = await executePosQuery(restaurant, sql, 'mesas_list');
        const list = rows || [];

        const data = {
            activas: list.filter(r => r.tab === 'ACTIVAS').map(r => ({
                folio: r.folio,
                numcheque: r.numcheque,
                mesa: r.mesa,
                mesero: r.mesero,
                tipo_servicio: r.tipo_servicio,
                fecha: r.fecha,
                total: Number(r.total || 0),
                nopersonas: Number(r.nopersonas || 1),
                estado: r.estado
            })),
            historial: list.filter(r => r.tab === 'HISTORIAL').map(r => ({
                folio: r.folio,
                numcheque: r.numcheque,
                mesa: r.mesa,
                mesero: r.mesero,
                tipo_servicio: r.tipo_servicio,
                fecha: r.fecha,
                total: Number(r.total || 0),
                nopersonas: Number(r.nopersonas || 1),
                estado: r.estado
            }))
        };

        res.status(200).json({ success: true, data });
    } catch (error) {
        console.error('[POS-Service] Error mesas-turno:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ==================================================================
// 2. DETALLE DE CUENTA ESPECÍFICA (PRODUCTOS, CANCELADOS Y PAGOS)
// ==================================================================
app.get('/dashboard/:restaurantId/cuenta/:folio', authenticateToken, async (req, res) => {
    const { restaurantId, folio } = req.params;

    try {
        const restaurantServiceUrl = process.env.RESTAURANT_SERVICE_URL || 'http://restaurant-service:4002';
        const resp = await fetch(`${restaurantServiceUrl}/internal/data/${restaurantId}`, {
            headers: { 'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY }
        });
        const restaurantData = await resp.json();

        if (!resp.ok || !restaurantData.success) {
            return res.status(404).json({ success: false, message: 'Restaurante no encontrado.' });
        }
        const restaurant = restaurantData.restaurant;
        if (!isOwnerOrSuperAdmin(restaurant, req.user)) {
            return res.status(403).json({ success: false, message: 'No tienes permiso para acceder a este restaurante.' });
        }

        const safeFolio = sanitizeSqlLiteral(folio);
        const sql = `
            DECLARE @folio VARCHAR(50) = '${safeFolio}';

            -- 1. INFO GENERAL DE LA CUENTA
            SELECT TOP 1
                'INFO' AS seccion,
                CAST(c.folio AS VARCHAR(50)) AS folio,
                ISNULL(NULLIF(LTRIM(RTRIM(CAST(c.mesa AS VARCHAR(50)))), ''), 'Mostrador') AS mesa,
                CASE WHEN c.idmesero IS NULL OR LTRIM(RTRIM(CAST(c.idmesero AS VARCHAR(50)))) = '' THEN 'Caja' ELSE 'Mesero ' + LTRIM(RTRIM(CAST(c.idmesero AS VARCHAR(50)))) END AS mesero,
                CASE 
                    WHEN c.tipodeservicio = 1 OR c.idarearestaurant = '01' THEN 'Comedor'
                    WHEN c.tipodeservicio = 2 OR c.idarearestaurant = '02' THEN 'Domicilio'
                    WHEN c.tipodeservicio = 3 OR c.idarearestaurant = '03' THEN 'Rápido'
                    ELSE 'Otro' 
                END AS tipo_servicio,
                c.fecha,
                CAST(c.total AS DECIMAL(12,2)) AS total,
                CAST(ISNULL(c.subtotal, c.total) AS DECIMAL(12,2)) AS subtotal,
                CAST(ISNULL(c.totaldescuentos, 0) AS DECIMAL(12,2)) AS descuento,
                CAST(ISNULL(c.cambio, 0) AS DECIMAL(12,2)) AS cambio
            FROM (
                SELECT folio, mesa, idmesero, tipodeservicio, CAST(tipodeservicio AS VARCHAR(10)) AS idarearestaurant, fecha, total, subtotal, totaldescuentos, cambio FROM cheques WHERE CAST(folio AS VARCHAR(50)) = @folio
                UNION ALL
                SELECT folio, mesa, idmesero, CAST(idarearestaurant AS INT) AS tipodeservicio, idarearestaurant, fecha, total, subtotal, totaldescuentos, cambio FROM tempcheques WHERE CAST(folio AS VARCHAR(50)) = @folio
            ) c

            UNION ALL

            -- 2. PRODUCTOS
            SELECT 
                'PRODUCTO' AS seccion,
                LTRIM(RTRIM(d.idproducto)) AS folio,
                ISNULL(p.descripcion, d.idproducto) AS mesa,
                CAST(d.cantidad AS VARCHAR(20)) AS mesero,
                '' AS tipo_servicio,
                NULL AS fecha,
                CAST(d.cantidad * d.precio AS DECIMAL(12,2)) AS total,
                CAST(d.precio AS DECIMAL(12,2)) AS subtotal,
                CAST(ISNULL(d.descuento, 0) AS DECIMAL(12,2)) AS descuento,
                0 AS cambio
            FROM (
                SELECT idproducto, foliodet, cantidad, precio, descuento FROM cheqdet WHERE CAST(foliodet AS VARCHAR(50)) = @folio
                UNION ALL
                SELECT idproducto, foliodet, cantidad, precio, descuento FROM tempcheqdet WHERE CAST(foliodet AS VARCHAR(50)) = @folio
            ) d
            LEFT JOIN productos p ON d.idproducto = p.idproducto

            UNION ALL

            -- 3. CANCELADOS
            SELECT 
                'CANCELADO' AS seccion,
                LTRIM(RTRIM(c.clave)) AS folio,
                ISNULL(p.descripcion, c.clave) AS mesa,
                CAST(c.cantidad AS VARCHAR(20)) AS mesero,
                ISNULL(NULLIF(LTRIM(RTRIM(c.razon)), ''), 'ERROR DE CAPTURA') AS tipo_servicio,
                c.fecha,
                CAST(c.cantidad * c.precio AS DECIMAL(12,2)) AS total,
                CAST(c.precio AS DECIMAL(12,2)) AS subtotal,
                0 AS descuento,
                0 AS cambio
            FROM (
                SELECT clave, foliocheque, cantidad, razon, fecha, precio FROM cancela WHERE CAST(foliocheque AS VARCHAR(50)) = @folio
                UNION ALL
                SELECT clave, foliocheque, cantidad, razon, fecha, precio FROM tempcancela WHERE CAST(foliocheque AS VARCHAR(50)) = @folio
            ) c
            LEFT JOIN productos p ON c.clave = p.idproducto

            UNION ALL

            -- 4. PAGOS
            SELECT 
                'PAGO' AS seccion,
                ISNULL(fp.descripcion, cp.idformadepago) AS folio,
                '' AS mesa,
                '' AS mesero,
                '' AS tipo_servicio,
                NULL AS fecha,
                CAST(cp.importe AS DECIMAL(12,2)) AS total,
                CAST(cp.importe AS DECIMAL(12,2)) AS subtotal,
                CAST(ISNULL(cp.propina, 0) AS DECIMAL(12,2)) AS descuento,
                0 AS cambio
            FROM (
                SELECT idformadepago, folio, importe, propina FROM chequespagos WHERE CAST(folio AS VARCHAR(50)) = @folio
                UNION ALL
                SELECT idformadepago, folio, importe, propina FROM tempchequespagos WHERE CAST(folio AS VARCHAR(50)) = @folio
            ) cp
            LEFT JOIN formasdepago fp ON cp.idformadepago = fp.idformadepago;
        `;

        const rows = await executePosQuery(restaurant, sql, 'cuenta_det');
        const all = rows || [];

        const info = all.find(r => r.seccion === 'INFO') || {};
        const productos = all.filter(r => r.seccion === 'PRODUCTO').map(p => ({
            codigo: p.folio,
            producto: p.mesa,
            cantidad: Math.round(Number(p.mesero || 1)),
            precio: Number(p.subtotal || 0),
            total: Number(p.total || 0),
            descuento: Number(p.descuento || 0)
        }));

        const cancelados = all.filter(r => r.seccion === 'CANCELADO').map(c => ({
            codigo: c.folio,
            producto: c.mesa,
            cantidad: Math.round(Number(c.mesero || 1)),
            razon: c.tipo_servicio,
            total: Number(c.total || 0)
        }));

        const pagos = all.filter(r => r.seccion === 'PAGO').map(pg => ({
            metodo: pg.folio,
            importe: Number(pg.total || 0),
            propina: Number(pg.descuento || 0)
        }));

        const totalPagado = pagos.reduce((sum, item) => sum + item.importe, 0);
        const totalPropina = pagos.reduce((sum, item) => sum + item.propina, 0);

        const detalle = {
            cuenta: {
                folio: info.folio || folio,
                mesa: info.mesa || 'Mostrador',
                mesero: info.mesero || 'Caja',
                tipo_servicio: info.tipo_servicio || 'Rápido',
                fecha: info.fecha,
                total: Number(info.total || 0),
                subtotal: Number(info.subtotal || 0),
                descuento: Number(info.descuento || 0),
                cambio: Number(info.cambio || 0)
            },
            productos,
            cancelados,
            pagos,
            totales: {
                subtotal: Number(info.subtotal || info.total || 0),
                descuento: Number(info.descuento || 0),
                propina: totalPropina,
                pagado: totalPagado > 0 ? totalPagado : Number(info.total || 0),
                cambio: Number(info.cambio || 0)
            }
        };

        res.status(200).json({ success: true, data: detalle });
    } catch (error) {
        console.error('[POS-Service] Error cuenta detalle:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ==================================================================
// DESEMPEÑO DE MESEROS EN EL TURNO (/meseros-turno)
// ==================================================================
app.get('/dashboard/:restaurantId/meseros-turno', authenticateToken, async (req, res) => {
    const { restaurantId } = req.params;

    try {
        const restaurantServiceUrl = process.env.RESTAURANT_SERVICE_URL || 'http://restaurant-service:4002';
        const resp = await fetch(`${restaurantServiceUrl}/internal/data/${restaurantId}`, {
            headers: { 'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY }
        });
        const restaurantData = await resp.json();

        if (!resp.ok || !restaurantData.success) {
            return res.status(404).json({ success: false, message: 'Restaurante no encontrado.' });
        }
        const restaurant = restaurantData.restaurant;
        if (!isOwnerOrSuperAdmin(restaurant, req.user)) {
            return res.status(403).json({ success: false, message: 'No tienes permiso para acceder a este restaurante.' });
        }

        const sql = `
            DECLARE @turno INT = (SELECT TOP 1 idturno FROM turnos ORDER BY idturno DESC);

            WITH PagosCerrados AS (
                SELECT 
                    CAST(folio AS VARCHAR(50)) AS folio,
                    SUM(CAST(ISNULL(propina, 0) AS DECIMAL(12,2))) AS propina_pago
                FROM chequespagos 
                WHERE idturno_cierre = @turno 
                   OR folio IN (SELECT folio FROM cheques WHERE idturno = @turno AND cancelado = 0)
                GROUP BY folio
            ),
            PagosTemp AS (
                SELECT 
                    CAST(folio AS VARCHAR(50)) AS folio,
                    SUM(CAST(ISNULL(propina, 0) AS DECIMAL(12,2))) AS propina_pago
                FROM tempchequespagos
                GROUP BY folio
            ),
            TodosCheques AS (
                -- Cheques cerrados del turno
                SELECT 
                    'C_' + CAST(c.folio AS VARCHAR(50)) AS uid_folio,
                    CAST(c.total AS DECIMAL(12,2)) AS total,
                    ISNULL(CAST(c.nopersonas AS INT), 1) AS nopersonas,
                    ISNULL(NULLIF(LTRIM(RTRIM(CAST(c.idmesero AS VARCHAR(50)))), ''), 'CAJA') AS idmesero,
                    CASE 
                        WHEN ISNULL(pc.propina_pago, 0) > ISNULL(CAST(c.propina AS DECIMAL(12,2)), 0) 
                        THEN ISNULL(pc.propina_pago, 0) 
                        ELSE ISNULL(CAST(c.propina AS DECIMAL(12,2)), 0) 
                    END AS propina_total
                FROM cheques c
                LEFT JOIN PagosCerrados pc ON CAST(c.folio AS VARCHAR(50)) = pc.folio
                WHERE c.idturno = @turno AND c.cancelado = 0

                UNION ALL

                -- Cuentas activas y cobradas del turno en curso (tempcheques usa idturno = 0 en cuentas abiertas)
                SELECT 
                    'T_' + CAST(tc.folio AS VARCHAR(50)) AS uid_folio,
                    CAST(tc.total AS DECIMAL(12,2)) AS total,
                    ISNULL(CAST(tc.nopersonas AS INT), 1) AS nopersonas,
                    ISNULL(NULLIF(LTRIM(RTRIM(CAST(tc.idmesero AS VARCHAR(50)))), ''), 'CAJA') AS idmesero,
                    CASE 
                        WHEN ISNULL(pt.propina_pago, 0) > ISNULL(CAST(tc.propina AS DECIMAL(12,2)), 0) 
                        THEN ISNULL(pt.propina_pago, 0) 
                        ELSE ISNULL(CAST(tc.propina AS DECIMAL(12,2)), 0) 
                    END AS propina_total
                FROM tempcheques tc
                LEFT JOIN PagosTemp pt ON CAST(tc.folio AS VARCHAR(50)) = pt.folio
                WHERE (tc.idturno = @turno OR tc.idturno = 0 OR tc.idturno IS NULL) AND tc.cancelado = 0
            ),
            PropinasCaja AS (
                SELECT 
                    LTRIM(RTRIM(REPLACE(concepto, 'PAGO PROPINA A MESERO:', ''))) AS nombre_mesero,
                    SUM(CAST(ISNULL(importe, 0) AS DECIMAL(12,2))) AS propina_pagada_caja
                FROM movtoscaja
                WHERE idturno = @turno AND pagodepropina = 1 AND cancelado = 0
                GROUP BY LTRIM(RTRIM(REPLACE(concepto, 'PAGO PROPINA A MESERO:', '')))
            )
            SELECT
                'TOTAL_GENERAL' AS nivel,
                'Todos' AS mesero_id,
                'Equipo General' AS nombre,
                ISNULL(SUM(tc.total), 0) AS ventas_totales,
                ISNULL(SUM(tc.propina_total), 0) AS propinas_totales,
                ISNULL((SELECT SUM(propina_pagada_caja) FROM PropinasCaja), 0) AS propinas_pagadas,
                COUNT(DISTINCT tc.uid_folio) AS cuentas_totales,
                ISNULL(SUM(tc.nopersonas), 0) AS personas_atendidas,
                ISNULL(SUM(tc.total) / NULLIF(COUNT(DISTINCT tc.uid_folio), 0), 0) AS ticket_promedio
            FROM TodosCheques tc

            UNION ALL

            SELECT
                'INDIVIDUAL' AS nivel,
                tc.idmesero AS mesero_id,
                CASE 
                    WHEN tc.idmesero = 'CAJA' THEN 'Caja / Mostrador' 
                    ELSE ISNULL(NULLIF(LTRIM(RTRIM(m.nombre)), ''), 'Mesero ' + tc.idmesero) 
                END AS nombre,
                ISNULL(SUM(tc.total), 0) AS ventas_totales,
                ISNULL(SUM(tc.propina_total), 0) AS propinas_totales,
                ISNULL(MAX(pcj.propina_pagada_caja), 0) AS propinas_pagadas,
                COUNT(DISTINCT tc.uid_folio) AS cuentas_totales,
                ISNULL(SUM(tc.nopersonas), 0) AS personas_atendidas,
                ISNULL(SUM(tc.total) / NULLIF(COUNT(DISTINCT tc.uid_folio), 0), 0) AS ticket_promedio
            FROM TodosCheques tc
            LEFT JOIN meseros m ON tc.idmesero = LTRIM(RTRIM(CAST(m.idmesero AS VARCHAR(50))))
            LEFT JOIN PropinasCaja pcj ON UPPER(LTRIM(RTRIM(m.nombre))) = UPPER(pcj.nombre_mesero)
            GROUP BY tc.idmesero, m.nombre
            ORDER BY nivel DESC, ventas_totales DESC;
        `;

        const rows = await executePosQuery(restaurant, sql, 'get_meseros_turno');
        const list = rows || [];

        const general = list.find(r => r.nivel === 'TOTAL_GENERAL') || {};
        const individualRows = list.filter(r => r.nivel === 'INDIVIDUAL');
        const totalVenta = Number(general.ventas_totales || 1);

        const propinasTotalesResumen = Number(general.propinas_totales || 0);
        const propinasPagadasResumen = Number(general.propinas_pagadas || 0);
        const propinasPendientesResumen = Math.max(0, Number((propinasTotalesResumen - propinasPagadasResumen).toFixed(2)));

        const data = {
            resumen: {
                ventas_totales: Number(general.ventas_totales || 0),
                propinas_totales: propinasTotalesResumen,
                propinas_pagadas: propinasPagadasResumen,
                propinas_en_cuenta: propinasPendientesResumen,
                cuentas_totales: Number(general.cuentas_totales || 0),
                personas_atendidas: Number(general.personas_atendidas || 0),
                ticket_promedio: Number(general.ticket_promedio || 0)
            },
            meseros: individualRows.map(m => {
                const ventas = Number(m.ventas_totales || 0);
                const propTotales = Number(m.propinas_totales || 0);
                const propPagadas = Number(m.propinas_pagadas || 0);
                const propEnCuenta = Math.max(0, Number((propTotales - propPagadas).toFixed(2)));

                return {
                    id: m.mesero_id,
                    nombre: m.nombre,
                    es_caja: m.mesero_id === 'CAJA',
                    ventas: ventas,
                    propinas: propTotales,
                    propinas_pagadas: propPagadas,
                    propinas_en_cuenta: propEnCuenta,
                    cuentas: Number(m.cuentas_totales || 0),
                    personas: Number(m.personas_atendidas || 0),
                    ticket_promedio: Number(m.ticket_promedio || 0),
                    porcentaje_ventas: Number(((ventas / (totalVenta || 1)) * 100).toFixed(1))
                };
            })
        };

        res.status(200).json({ success: true, data });
    } catch (error) {
        console.error('[POS-Service] Error meseros-turno:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});


// ==================================================================
// MÓDULO TURNOS: TURNO ACTUAL E HISTORIAL DE TURNOS CERRADOS
// ==================================================================
app.get('/dashboard/:restaurantId/turnos', authenticateToken, async (req, res) => {
    const { restaurantId } = req.params;

    try {
        const restaurantServiceUrl = process.env.RESTAURANT_SERVICE_URL || 'http://restaurant-service:4002';
        const resp = await fetch(`${restaurantServiceUrl}/internal/data/${restaurantId}`, {
            headers: { 'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY }
        });
        const restaurantData = await resp.json();

        if (!resp.ok || !restaurantData.success) {
            return res.status(404).json({ success: false, message: 'Restaurante no encontrado.' });
        }
        const restaurant = restaurantData.restaurant;
        if (!isOwnerOrSuperAdmin(restaurant, req.user)) {
            return res.status(403).json({ success: false, message: 'No tienes permiso para acceder a este restaurante.' });
        }

        const sql = `
            DECLARE @turnoActual INT = (SELECT TOP 1 idturno FROM turnos ORDER BY idturno DESC);

            -- 1. TURNO ACTUAL (EN CURSO O ÚLTIMO)
            WITH ChequesActual AS (
                SELECT CAST(folio AS VARCHAR(50)) AS folio, CAST(total AS DECIMAL(12,2)) AS total 
                FROM cheques WHERE idturno = @turnoActual 
                UNION ALL 
                SELECT CAST(folio AS VARCHAR(50)) AS folio, CAST(total AS DECIMAL(12,2)) AS total 
                FROM tempcheques WHERE idturno = @turnoActual
            )
            SELECT 
                'ACTUAL' AS seccion,
                t.idturno,
                ISNULL(NULLIF(LTRIM(RTRIM(t.cajero)), ''), 'Caja Principal') AS cajero,
                t.apertura,
                t.cierre,
                DATEDIFF(minute, t.apertura, GETDATE()) AS minutos_abierto,
                CASE WHEN t.cierre IS NULL THEN 'EN CURSO' ELSE 'CERRADO' END AS estado,
                ISNULL(SUM(ca.total), 0) AS ventas,
                COUNT(ca.folio) AS cuentas,
                ISNULL(SUM(ca.total) / NULLIF(COUNT(ca.folio), 0), 0) AS ticket_promedio,
                ISNULL((SELECT SUM(propina) FROM chequespagos WHERE idturno_cierre = @turnoActual), 0) AS propinas
            FROM turnos t
            LEFT JOIN ChequesActual ca ON 1=1
            WHERE t.idturno = @turnoActual
            GROUP BY t.idturno, t.cajero, t.apertura, t.cierre

            UNION ALL

            -- 2. HISTORIAL DE TURNOS CERRADOS
            SELECT 
                'HISTORIAL' AS seccion,
                t.idturno,
                ISNULL(NULLIF(LTRIM(RTRIM(t.cajero)), ''), 'Caja') AS cajero,
                t.apertura,
                t.cierre,
                0 AS minutos_abierto,
                'CERRADO' AS estado,
                ISNULL(rc.ventas, 0) AS ventas,
                ISNULL(rc.cuentas, 0) AS cuentas,
                0 AS ticket_promedio,
                ISNULL(rp.propinas, 0) AS propinas
            FROM turnos t
            LEFT JOIN (
                SELECT idturno, COUNT(folio) AS cuentas, CAST(SUM(total) AS DECIMAL(12,2)) AS ventas 
                FROM cheques GROUP BY idturno
            ) rc ON t.idturno = rc.idturno
            LEFT JOIN (
                SELECT idturno_cierre AS idturno, CAST(SUM(propina) AS DECIMAL(12,2)) AS propinas 
                FROM chequespagos GROUP BY idturno_cierre
            ) rp ON t.idturno = rp.idturno
            WHERE t.idturno <> @turnoActual OR t.cierre IS NOT NULL
            ORDER BY seccion ASC, idturno DESC;
        `;

        const rows = await executePosQuery(restaurant, sql, 'turnos_info');
        const list = rows || [];

        const actualRow = list.find(r => r.seccion === 'ACTUAL') || {};
        const historialRows = list.filter(r => r.seccion === 'HISTORIAL');

        // Formato amigable de tiempo transcurrido (ej: "1 h 33 min")
        const mins = Number(actualRow.minutos_abierto || 0);
        const horas = Math.floor(mins / 60);
        const minsRestantes = mins % 60;
        const tiempoAbierto = horas > 0 ? `${horas} h ${minsRestantes} min` : `${minsRestantes} min`;

        // Totales del rango del historial
        let ventasRango = 0;
        let cuentasRango = 0;
        let propinasRango = 0;

        const turnosHistorial = historialRows.map(t => {
            const v = Number(t.ventas || 0);
            const c = Number(t.cuentas || 0);
            const p = Number(t.propinas || 0);
            ventasRango += v;
            cuentasRango += c;
            propinasRango += p;

            return {
                idturno: t.idturno,
                apertura: t.apertura,
                cierre: t.cierre,
                cajero: t.cajero,
                cuentas: c,
                ventas: v,
                propinas: p
            };
        });

        const responsePayload = {
            turno_actual: {
                idturno: actualRow.idturno || null,
                estado: actualRow.estado || 'EN CURSO',
                tiempo_abierto: tiempoAbierto,
                cajero: actualRow.cajero || 'Caja Principal',
                apertura: actualRow.apertura,
                cierre: actualRow.cierre,
                ventas: Number(actualRow.ventas || 0),
                cuentas: Number(actualRow.cuentas || 0),
                ticket_promedio: Number(actualRow.ticket_promedio || 0),
                propinas: Number(actualRow.propinas || 0)
            },
            historial: {
                resumen_rango: {
                    turnos_cerrados: turnosHistorial.length,
                    ventas_rango: ventasRango,
                    cuentas_rango: cuentasRango,
                    propinas_rango: propinasRango
                },
                turnos: turnosHistorial
            }
        };

        res.status(200).json({ success: true, data: responsePayload });
    } catch (error) {
        console.error('[POS-Service] Error en /dashboard/turnos:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ==================================================================
// MÓDULO VENTAS: RESUMEN Y ÓRDENES POR TURNO O PERÍODO
// ==================================================================
app.get('/dashboard/:restaurantId/ventas', authenticateToken, async (req, res) => {
    const { restaurantId } = req.params;
    const { filtro = 'turno', fechaInicio, fechaFin } = req.query;

    try {
        const restaurantServiceUrl = process.env.RESTAURANT_SERVICE_URL || 'http://restaurant-service:4002';
        const resp = await fetch(`${restaurantServiceUrl}/internal/data/${restaurantId}`, {
            headers: { 'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY }
        });
        const restaurantData = await resp.json();

        if (!resp.ok || !restaurantData.success) {
            return res.status(404).json({ success: false, message: 'Restaurante no encontrado.' });
        }
        const restaurant = restaurantData.restaurant;
        if (!isOwnerOrSuperAdmin(restaurant, req.user)) {
            return res.status(403).json({ success: false, message: 'No tienes permiso para acceder a este restaurante.' });
        }

        let sql = '';

        if (filtro === 'turno') {
            // MODO TURNO ACTUAL
            sql = `
                DECLARE @turno INT = (SELECT TOP 1 idturno FROM turnos ORDER BY idturno DESC);
                WITH ChequesTurno AS (
                    SELECT CAST(folio AS VARCHAR(50)) AS folio, CAST(total AS DECIMAL(12,2)) AS total, 
                           CAST(totalalimentos AS DECIMAL(12,2)) AS totalalimentos, CAST(totalbebidas AS DECIMAL(12,2)) AS totalbebidas, 
                           CAST(totalotros AS DECIMAL(12,2)) AS totalotros, CAST(totalimpuesto1 AS DECIMAL(12,2)) AS totalimpuesto1, 
                           CAST(ISNULL(totaldescuentos, 0) AS DECIMAL(12,2)) AS descuento,
                           tipodeservicio, idmesero, fecha, mesa
                    FROM cheques WHERE idturno = @turno 
                    UNION ALL 
                    SELECT CAST(folio AS VARCHAR(50)) AS folio, CAST(total AS DECIMAL(12,2)) AS total, 
                           CAST(totalalimentos AS DECIMAL(12,2)) AS totalalimentos, CAST(totalbebidas AS DECIMAL(12,2)) AS totalbebidas, 
                           CAST(totalotros AS DECIMAL(12,2)) AS totalotros, CAST(totalimpuesto1 AS DECIMAL(12,2)) AS totalimpuesto1, 
                           CAST(ISNULL(totaldescuentos, 0) AS DECIMAL(12,2)) AS descuento,
                           CAST(idarearestaurant AS INT) AS tipodeservicio, idmesero, fecha, mesa
                    FROM tempcheques WHERE idturno = @turno
                )
                -- 1. RESUMEN
                SELECT 
                    'RESUMEN' AS seccion,
                    (SELECT TOP 1 ISNULL(cajero, 'Cajero') FROM turnos WHERE idturno = @turno) AS concepto,
                    COUNT(folio) AS tickets,
                    ISNULL(SUM(total), 0) AS ventas,
                    ISNULL(SUM(descuento), 0) AS descuentos,
                    ISNULL(SUM(total) / NULLIF(COUNT(folio), 0), 0) AS ticket_promedio,
                    ISNULL(SUM(totalalimentos), 0) AS alimentos,
                    ISNULL(SUM(totalbebidas), 0) AS bebidas,
                    ISNULL(SUM(totalotros), 0) AS otros,
                    ISNULL(SUM(totalimpuesto1), 0) AS iva
                FROM ChequesTurno

                UNION ALL

                -- 2. CAJA Y PAGOS
                SELECT 
                    'PAGOS' AS seccion,
                    ISNULL(fp.descripcion, cp.idformadepago) AS concepto,
                    COUNT(*) AS tickets,
                    SUM(cp.importe) AS ventas,
                    0 AS descuentos, 0 AS ticket_promedio, 0 AS alimentos, 0 AS bebidas, 0 AS otros, 0 AS iva
                FROM chequespagos cp
                LEFT JOIN formasdepago fp ON cp.idformadepago = fp.idformadepago
                WHERE cp.idturno_cierre = @turno
                GROUP BY fp.descripcion, cp.idformadepago

                UNION ALL

                -- 3. TIPO DE SERVICIO
                SELECT 
                    'TIPO_SERVICIO' AS seccion,
                    CASE WHEN s.tipodeservicio = 1 THEN 'Comedor' WHEN s.tipodeservicio = 2 THEN 'Domicilio' WHEN s.tipodeservicio = 3 THEN 'Rápido' ELSE 'Otro' END AS concepto,
                    COUNT(*) AS tickets,
                    SUM(s.total) AS ventas,
                    0 AS descuentos, 0 AS ticket_promedio, 0 AS alimentos, 0 AS bebidas, 0 AS otros, 0 AS iva
                FROM ChequesTurno s
                GROUP BY s.tipodeservicio

                UNION ALL

                -- 4. ÓRDENES DEL TURNO
                SELECT TOP 50
                    'ORDENES' AS seccion,
                    o.folio AS concepto,
                    1 AS tickets,
                    o.total AS ventas,
                    o.descuento AS descuentos,
                    0 AS ticket_promedio,
                    0 AS alimentos, 0 AS bebidas, 0 AS otros, 0 AS iva
                FROM ChequesTurno o
                ORDER BY seccion ASC, ventas DESC;
            `;
        } else {
            // MODO RANGO DE FECHAS (HOY, 7 DÍAS, 30 DÍAS, ESTE MES, CUSTOM)
            let dateCondition = '';
            if (filtro === 'hoy') {
                dateCondition = "CAST(c.fecha AS DATE) = CAST(GETDATE() AS DATE)";
            } else if (filtro === '7dias') {
                dateCondition = "c.fecha >= DATEADD(day, -7, GETDATE())";
            } else if (filtro === '30dias') {
                dateCondition = "c.fecha >= DATEADD(day, -30, GETDATE())";
            } else if (filtro === 'mes') {
                dateCondition = "YEAR(c.fecha) = YEAR(GETDATE()) AND MONTH(c.fecha) = MONTH(GETDATE())";
            } else if (filtro === 'custom' && fechaInicio && fechaFin) {
                const safeInicio = sanitizeSqlDate(fechaInicio);
                const safeFin = sanitizeSqlDate(fechaFin);
                if (!safeInicio || !safeFin) {
                    return res.status(400).json({ success: false, message: 'Formato de fecha inválido. Usa YYYY-MM-DD.' });
                }
                dateCondition = `CAST(c.fecha AS DATE) >= '${safeInicio}' AND CAST(c.fecha AS DATE) <= '${safeFin}'`;
            } else {
                dateCondition = "c.fecha >= DATEADD(day, -30, GETDATE())";
            }

            sql = `
                -- 1. RESUMEN GLOBAL DEL PERIODO
                SELECT 
                    'RESUMEN_PERIODO' AS seccion,
                    'Global' AS concepto,
                    COUNT(c.folio) AS tickets,
                    ISNULL(SUM(c.total), 0) AS ventas,
                    ISNULL(SUM(c.totaldescuentos), 0) AS descuentos,
                    ISNULL(SUM(c.total) / NULLIF(COUNT(c.folio), 0), 0) AS ticket_promedio,
                    0 AS alimentos, 0 AS bebidas, 0 AS otros, 0 AS iva
                FROM cheques c
                WHERE c.cancelado = 0 AND ${dateCondition}

                UNION ALL

                -- 2. DESGLOSE DIARIO (GRÁFICA Y DETALLE)
                SELECT 
                    'DIARIO' AS seccion,
                    CONVERT(VARCHAR(10), c.fecha, 120) AS concepto,
                    COUNT(c.folio) AS tickets,
                    ISNULL(SUM(c.total), 0) AS ventas,
                    ISNULL(SUM(c.totaldescuentos), 0) AS descuentos,
                    ISNULL(SUM(c.total) / NULLIF(COUNT(c.folio), 0), 0) AS ticket_promedio,
                    0 AS alimentos, 0 AS bebidas, 0 AS otros, 0 AS iva
                FROM cheques c
                WHERE c.cancelado = 0 AND ${dateCondition}
                GROUP BY CONVERT(VARCHAR(10), c.fecha, 120)

                UNION ALL

                -- 3. ÓRDENES DEL PERIODO
                SELECT TOP 100
                    'ORDENES' AS seccion,
                    CAST(c.folio AS VARCHAR(50)) AS concepto,
                    1 AS tickets,
                    CAST(c.total AS DECIMAL(12,2)) AS ventas,
                    CAST(ISNULL(c.totaldescuentos, 0) AS DECIMAL(12,2)) AS descuentos,
                    0 AS ticket_promedio,
                    0 AS alimentos, 0 AS bebidas, 0 AS otros, 0 AS iva
                FROM cheques c
                WHERE c.cancelado = 0 AND ${dateCondition}
                ORDER BY seccion ASC, ventas DESC;
            `;
        }

        const rows = await executePosQuery(restaurant, sql, 'ventas_info');
        const list = rows || [];

        let payload = {};

        if (filtro === 'turno') {
            const r = list.find(x => x.seccion === 'RESUMEN') || {};
            const pagosRows = list.filter(x => x.seccion === 'PAGOS');
            const servicioRows = list.filter(x => x.seccion === 'TIPO_SERVICIO');
            const totalVenta = Number(r.ventas || 1);

            payload = {
                modo: 'turno',
                cajero: r.concepto || 'Caja Principal',
                resumen: {
                    venta_total: Number(r.ventas || 0),
                    tickets: Number(r.tickets || 0),
                    ticket_promedio: Number(r.ticket_promedio || 0),
                    descuentos: Number(r.descuentos || 0)
                },
                categorias: {
                    alimentos: Number(r.alimentos || 0),
                    bebidas: Number(r.bebidas || 0),
                    otros: Number(r.otros || 0),
                    iva: Number(r.iva || 0),
                    venta_total: Number(r.ventas || 0)
                },
                formas_pago: pagosRows.map(p => ({
                    forma: p.concepto,
                    total: Number(p.ventas || 0),
                    tickets: Number(p.tickets || 0)
                })),
                tipos_servicio: servicioRows.map(s => {
                    const v = Number(s.ventas || 0);
                    return {
                        servicio: s.concepto,
                        tickets: Number(s.tickets || 0),
                        ventas: v,
                        porcentaje: Number(((v / totalVenta) * 100).toFixed(1))
                    };
                }),
                ordenes: list.filter(x => x.seccion === 'ORDENES').map(o => ({
                    folio: o.concepto,
                    total: Number(o.ventas || 0),
                    descuento: Number(o.descuentos || 0)
                }))
            };
        } else {
            const r = list.find(x => x.seccion === 'RESUMEN_PERIODO') || {};
            const diarios = list.filter(x => x.seccion === 'DIARIO').sort((a, b) => a.concepto.localeCompare(b.concepto));

            payload = {
                modo: 'periodo',
                filtro: filtro,
                resumen: {
                    venta_total: Number(r.ventas || 0),
                    tickets: Number(r.tickets || 0),
                    ticket_promedio: Number(r.ticket_promedio || 0),
                    descuentos: Number(r.descuentos || 0)
                },
                detalle_diario: diarios.map(d => ({
                    fecha: d.concepto,
                    ventas: Number(d.ventas || 0),
                    tickets: Number(d.tickets || 0),
                    ticket_promedio: Number(d.ticket_promedio || 0),
                    descuentos: Number(d.descuentos || 0)
                })),
                ordenes: list.filter(x => x.seccion === 'ORDENES').map(o => ({
                    folio: o.concepto,
                    total: Number(o.ventas || 0),
                    descuento: Number(o.descuentos || 0)
                }))
            };
        }

        res.status(200).json({ success: true, data: payload });
    } catch (error) {
        console.error('[POS-Service] Error en /dashboard/ventas:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ==================================================================
// PRODUCTOS VENDIDOS POR CATEGORÍA DEL TURNO ACTUAL
// ==================================================================
app.get('/dashboard/:restaurantId/productos-categoria', authenticateToken, async (req, res) => {
    const { restaurantId } = req.params;

    try {
        const restaurantServiceUrl = process.env.RESTAURANT_SERVICE_URL || 'http://restaurant-service:4002';
        const resp = await fetch(`${restaurantServiceUrl}/internal/data/${restaurantId}`, {
            headers: { 'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY }
        });
        const restaurantData = await resp.json();

        if (!resp.ok || !restaurantData.success) {
            return res.status(404).json({ success: false, message: 'Restaurante no encontrado.' });
        }
        const restaurant = restaurantData.restaurant;
        if (!isOwnerOrSuperAdmin(restaurant, req.user)) {
            return res.status(403).json({ success: false, message: 'No tienes permiso para acceder a este restaurante.' });
        }

        const sql = `
            DECLARE @turno INT = (SELECT TOP 1 idturno FROM turnos ORDER BY idturno DESC);
            WITH VentasDetalle AS (
                SELECT cd.idproducto, cd.cantidad, cd.precio, (cd.cantidad * cd.precio) AS total 
                FROM cheqdet cd 
                INNER JOIN cheques c ON cd.foliodet = c.folio 
                WHERE c.idturno = @turno 
                UNION ALL 
                SELECT tcd.idproducto, tcd.cantidad, tcd.precio, (tcd.cantidad * tcd.precio) AS total 
                FROM tempcheqdet tcd 
                INNER JOIN tempcheques tc ON tcd.foliodet = tc.folio 
                WHERE tc.idturno = @turno
            ), 
            Agrupado AS (
                SELECT 
                    ISNULL(NULLIF(LTRIM(RTRIM(g.idgrupo)), ''), '00') AS idgrupo, 
                    ISNULL(NULLIF(LTRIM(RTRIM(g.descripcion)), ''), 'GENERAL') AS grupo, 
                    LTRIM(RTRIM(vd.idproducto)) AS clave, 
                    ISNULL(p.descripcion, vd.idproducto) AS descripcion, 
                    CAST(SUM(vd.cantidad) AS DECIMAL(12,2)) AS cantidad, 
                    CAST(AVG(vd.precio) AS DECIMAL(12,2)) AS precio, 
                    CAST(SUM(vd.total) AS DECIMAL(12,2)) AS total 
                FROM VentasDetalle vd 
                LEFT JOIN productos p ON vd.idproducto = p.idproducto 
                LEFT JOIN grupos g ON p.idgrupo = g.idgrupo 
                GROUP BY g.idgrupo, g.descripcion, vd.idproducto, p.descripcion
            ), 
            Totales AS (
                SELECT SUM(cantidad) AS total_piezas_general, SUM(total) AS total_dinero_general FROM Agrupado
            ), 
            TotalesGrupo AS (
                SELECT idgrupo, SUM(cantidad) AS total_piezas_grupo, SUM(total) AS total_dinero_grupo 
                FROM Agrupado 
                GROUP BY idgrupo
            ) 
            SELECT 
                a.idgrupo, 
                a.grupo, 
                a.clave, 
                a.descripcion, 
                CAST(a.cantidad AS INT) AS cantidad, 
                a.precio, 
                a.total, 
                CAST(ROUND((a.cantidad / NULLIF(tg.total_piezas_grupo, 0)) * 100, 2) AS DECIMAL(5,2)) AS pct_grupo, 
                CAST(ROUND((a.cantidad / NULLIF(t.total_piezas_general, 0)) * 100, 2) AS DECIMAL(5,2)) AS pct_total_prod, 
                tg.total_piezas_grupo, 
                tg.total_dinero_grupo, 
                t.total_piezas_general, 
                t.total_dinero_general 
            FROM Agrupado a 
            CROSS JOIN Totales t 
            INNER JOIN TotalesGrupo tg ON a.idgrupo = tg.idgrupo 
            ORDER BY a.idgrupo, a.total DESC;
        `;

        const rows = await executePosQuery(restaurant, sql, 'productos_categoria');
        const list = rows || [];

        const totalPiezas = list.length > 0 ? Number(list[0].total_piezas_general || 0) : 0;
        const totalDinero = list.length > 0 ? Number(list[0].total_dinero_general || 0) : 0;

        // Agrupar los artículos por categoría/grupo
        const gruposMap = {};
        list.forEach(item => {
            const gid = item.idgrupo;
            if (!gruposMap[gid]) {
                gruposMap[gid] = {
                    idgrupo: gid,
                    grupo: item.grupo,
                    total_piezas: Number(item.total_piezas_grupo || 0),
                    total_dinero: Number(item.total_dinero_grupo || 0),
                    pct_total_grupo: Number(((Number(item.total_piezas_grupo || 0) / (totalPiezas || 1)) * 100).toFixed(2)),
                    items: []
                };
            }

            gruposMap[gid].items.push({
                clave: item.clave,
                descripcion: item.descripcion,
                cantidad: Number(item.cantidad || 0),
                precio: Number(item.precio || 0),
                total: Number(item.total || 0),
                pct_grupo: Number(item.pct_grupo || 0),
                pct_total_prod: Number(item.pct_total_prod || 0)
            });
        });

        const categorias = Object.values(gruposMap);

        res.status(200).json({
            success: true,
            data: {
                resumen: {
                    total_productos: totalPiezas,
                    total_dinero: totalDinero,
                    total_categorias: categorias.length
                },
                categorias
            }
        });
    } catch (error) {
        console.error('[POS-Service] Error productos-categoria:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});


// ==================================================================
// MÓDULO REPORTES (BUSINESS INTELLIGENCE & ANALYTICS)
// ==================================================================
// ==================================================================
// MÓDULO REPORTES (BUSINESS INTELLIGENCE & ANALYTICS EN TIEMPO REAL)
// ==================================================================
app.get('/dashboard/:restaurantId/reportes', authenticateToken, async (req, res) => {
    const { restaurantId } = req.params;
    const { filtro = '30d', fechaInicio, fechaFin } = req.query;

    try {
        const restaurantServiceUrl = process.env.RESTAURANT_SERVICE_URL || 'http://restaurant-service:4002';
        const resp = await fetch(`${restaurantServiceUrl}/internal/data/${restaurantId}`, {
            headers: { 'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY }
        });
        const restaurantData = await resp.json();

        if (!resp.ok || !restaurantData.success) {
            return res.status(404).json({ success: false, message: 'Restaurante no encontrado.' });
        }
        const restaurant = restaurantData.restaurant;
        if (!isOwnerOrSuperAdmin(restaurant, req.user)) {
            return res.status(403).json({ success: false, message: 'No tienes permiso para acceder a este restaurante.' });
        }

        // 1. Cálculo de Rango de Fechas (YYYY-MM-DD)
        const hoy = new Date();
        const formatDateStr = (d) => d.toISOString().split('T')[0];

        let fInicio = formatDateStr(hoy);
        let fFin = formatDateStr(hoy);

        if (filtro === '7d') {
            const d = new Date();
            d.setDate(d.getDate() - 7);
            fInicio = formatDateStr(d);
        } else if (filtro === '30d') {
            const d = new Date();
            d.setDate(d.getDate() - 30);
            fInicio = formatDateStr(d);
        } else if (filtro === 'mes') {
            const d = new Date(hoy.getFullYear(), hoy.getMonth(), 1);
            fInicio = formatDateStr(d);
        } else if (filtro === 'custom' && fechaInicio && fechaFin) {
            const safeInicio = sanitizeSqlDate(fechaInicio);
            const safeFin = sanitizeSqlDate(fechaFin);
            if (!safeInicio || !safeFin) {
                return res.status(400).json({ success: false, message: 'Formato de fecha inválido. Usa YYYY-MM-DD.' });
            }
            fInicio = safeInicio;
            fFin = safeFin;
        }

        // 2. Consulta SQL Consolidada para Business Intelligence (Cheques + Tempcheques)
        const sql = `
            DECLARE @fInicio DATETIME = '${fInicio} 00:00:00';
            DECLARE @fFin DATETIME = '${fFin} 23:59:59';

            WITH AllCheques AS (
                SELECT folio, total, totaldescuentos, fecha, cancelado, estacion
                FROM cheques
                WHERE cancelado = 0 AND fecha BETWEEN @fInicio AND @fFin
                UNION ALL
                SELECT folio, total, ISNULL(totalsindescuento - total, 0) AS totaldescuentos, fecha, 0 AS cancelado, ISNULL(estacion, 'General') AS estacion
                FROM tempcheques
                WHERE fecha BETWEEN @fInicio AND @fFin
            ),
            AllDet AS (
                SELECT cd.idproducto, cd.cantidad, cd.precio, c.fecha
                FROM cheqdet cd
                INNER JOIN cheques c ON cd.foliodet = c.folio
                WHERE c.cancelado = 0 AND c.fecha BETWEEN @fInicio AND @fFin
                UNION ALL
                SELECT tcd.idproducto, tcd.cantidad, tcd.precio, tc.fecha
                FROM tempcheqdet tcd
                INNER JOIN tempcheques tc ON tcd.foliodet = tc.folio
                WHERE tc.fecha BETWEEN @fInicio AND @fFin
            )

            -- 1. RESUMEN DEL PERIODO
            SELECT 
                'RESUMEN' AS seccion,
                'Periodo' AS col1,
                '' AS col2,
                CAST(ISNULL(SUM(c.total), 0) AS DECIMAL(14,2)) AS num1,
                CAST(COUNT(c.folio) AS DECIMAL(14,2)) AS num2,
                CAST(ISNULL(SUM(c.totaldescuentos), 0) AS DECIMAL(14,2)) AS num3
            FROM AllCheques c

            UNION ALL

            -- 2. TENDENCIA DIARIA
            SELECT 
                'DIARIO' AS seccion,
                CONVERT(VARCHAR(10), c.fecha, 120) AS col1,
                DATENAME(weekday, c.fecha) AS col2,
                CAST(SUM(c.total) AS DECIMAL(14,2)) AS num1,
                CAST(COUNT(c.folio) AS DECIMAL(14,2)) AS num2,
                CAST(ISNULL(SUM(c.totaldescuentos), 0) AS DECIMAL(14,2)) AS num3
            FROM AllCheques c
            GROUP BY CONVERT(VARCHAR(10), c.fecha, 120), DATENAME(weekday, c.fecha)

            UNION ALL

            -- 3. ESTACIONES DE PUNTO DE VENTA
            SELECT 
                'ESTACIONES' AS seccion,
                ISNULL(NULLIF(LTRIM(RTRIM(c.estacion)), ''), 'Sin estación') AS col1,
                '' AS col2,
                CAST(SUM(c.total) AS DECIMAL(14,2)) AS num1,
                CAST(COUNT(c.folio) AS DECIMAL(14,2)) AS num2,
                0 AS num3
            FROM AllCheques c
            GROUP BY c.estacion

            UNION ALL

            -- 4. OPERACIÓN POR HORA
            SELECT 
                'HORAS' AS seccion,
                CAST(DATEPART(hour, c.fecha) AS VARCHAR(10)) AS col1,
                '' AS col2,
                CAST(SUM(c.total) AS DECIMAL(14,2)) AS num1,
                CAST(COUNT(c.folio) AS DECIMAL(14,2)) AS num2,
                CAST(SUM(c.total) / NULLIF(COUNT(c.folio), 0) AS DECIMAL(14,2)) AS num3
            FROM AllCheques c
            GROUP BY DATEPART(hour, c.fecha)

            UNION ALL

            -- 5. TOP PRODUCTOS MÁS VENDIDOS
            SELECT 
                'PRODUCTOS' AS seccion,
                t.descripcion AS col1,
                t.idproducto AS col2,
                t.total AS num1,
                t.cantidad AS num2,
                0 AS num3
            FROM (
                SELECT TOP 20
                    ISNULL(p.descripcion, d.idproducto) AS descripcion,
                    LTRIM(RTRIM(d.idproducto)) AS idproducto,
                    CAST(SUM(d.cantidad * d.precio) AS DECIMAL(14,2)) AS total,
                    CAST(SUM(d.cantidad) AS DECIMAL(14,2)) AS cantidad
                FROM AllDet d
                LEFT JOIN productos p ON d.idproducto = p.idproducto
                GROUP BY p.descripcion, d.idproducto
                ORDER BY SUM(d.cantidad) DESC
            ) t;
        `;

        const rows = await executePosQuery(restaurant, sql, 'reportes_bi');
        const list = rows || [];

        // Parseo estructurado
        const resRow = list.find(r => r.seccion === 'RESUMEN') || {};
        const totalVentas = Number(resRow.num1 || 0);
        const operaciones = Number(resRow.num2 || 0);
        const descuentos = Number(resRow.num3 || 0);
        const ticketPromedio = operaciones > 0 ? Number((totalVentas / operaciones).toFixed(2)) : 0;

        const tendenciaDiaria = list
            .filter(r => r.seccion === 'DIARIO')
            .map(r => ({
                fecha: r.col1,
                dia_semana: r.col2,
                ventas: Number(r.num1 || 0),
                operaciones: Number(r.num2 || 0),
                descuentos: Number(r.num3 || 0)
            }))
            .sort((a, b) => a.fecha.localeCompare(b.fecha));

        const estaciones = list
            .filter(r => r.seccion === 'ESTACIONES')
            .map(r => ({
                estacion: r.col1,
                ventas: Number(r.num1 || 0),
                tickets: Number(r.num2 || 0)
            }))
            .sort((a, b) => b.ventas - a.ventas);

        const porHora = list
            .filter(r => r.seccion === 'HORAS')
            .map(r => {
                const h = parseInt(r.col1, 10);
                const ampm = h >= 12 ? 'pm' : 'am';
                const h12 = h % 12 === 0 ? 12 : h % 12;
                return {
                    hora_num: h,
                    hora_label: `${h12}${ampm}`,
                    ventas: Number(r.num1 || 0),
                    operaciones: Number(r.num2 || 0),
                    ticket_promedio: Number(r.num3 || 0)
                };
            })
            .sort((a, b) => a.hora_num - b.hora_num);

        const productos = list
            .filter(r => r.seccion === 'PRODUCTOS')
            .map(r => ({
                producto: r.col1,
                codigo: r.col2,
                monto: Number(r.num1 || 0),
                cantidad: Number(r.num2 || 0)
            }));

        res.status(200).json({
            success: true,
            data: {
                periodo: {
                    filtro,
                    fecha_inicio: fInicio,
                    fecha_fin: fFin
                },
                resumen: {
                    ventas_totales: totalVentas,
                    operaciones,
                    ticket_promedio: ticketPromedio,
                    descuento_total: descuentos
                },
                tendencia_diaria: tendenciaDiaria,
                productos,
                estaciones,
                por_hora: porHora
            }
        });
    } catch (error) {
        console.error('[POS-Service] Error reportes BI:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ==================================================================
// MÓDULO CORTES: LISTADO DE CORTES Y AUDITORÍA DE CAJA
// ==================================================================

// ============================================================================
// 1. LISTADO DE CORTES HISTÓRICOS (Y TURNO ACTUAL)
// ============================================================================
app.get('/dashboard/:restaurantId/cortes', authenticateToken, async (req, res) => {
    const { restaurantId } = req.params;
    const { limite = 10, fechaInicio, fechaFin, incluirAbierto = 'true' } = req.query;

    try {
        const restaurantServiceUrl = process.env.RESTAURANT_SERVICE_URL || 'http://restaurant-service:4002';
        const resp = await fetch(`${restaurantServiceUrl}/internal/data/${restaurantId}`, {
            headers: { 'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY }
        });
        const restaurantData = await resp.json();

        if (!resp.ok || !restaurantData.success) {
            return res.status(404).json({ success: false, message: 'Restaurante no encontrado.' });
        }
        const restaurant = restaurantData.restaurant;
        if (!isOwnerOrSuperAdmin(restaurant, req.user)) {
            return res.status(403).json({ success: false, message: 'No tienes permiso para acceder a este restaurante.' });
        }

        let whereClause = incluirAbierto === 'true' ? 'WHERE 1=1' : 'WHERE t.cierre IS NOT NULL';
        if (fechaInicio && fechaFin) {
            const safeInicio = sanitizeSqlDate(fechaInicio);
            const safeFin = sanitizeSqlDate(fechaFin);
            if (!safeInicio || !safeFin) {
                return res.status(400).json({ success: false, message: 'Formato de fecha inválido. Usa YYYY-MM-DD.' });
            }
            whereClause += ` AND CAST(ISNULL(t.cierre, t.apertura) AS DATE) >= '${safeInicio}' AND CAST(ISNULL(t.cierre, t.apertura) AS DATE) <= '${safeFin}'`;
        }

        const sql = `
            SELECT TOP ${parseInt(limite, 10) || 10}
                t.idturno,
                CONVERT(VARCHAR(25), t.apertura, 126) AS apertura,
                CONVERT(VARCHAR(25), t.cierre, 126) AS cierre,
                CASE WHEN t.cierre IS NULL THEN 'ABIERTO' ELSE 'CERRADO' END AS estado,
                ISNULL(NULLIF(LTRIM(RTRIM(t.cajero)), ''), 'Caja') AS cajero,
                ISNULL(vt.cuentas, 0) AS cuentas,
                ISNULL(vt.folio_inicial, 0) AS folio_inicial,
                ISNULL(vt.folio_final, 0) AS folio_final,
                ISNULL(vt.ventas_brutas, 0) AS ventas_brutas,
                ISNULL(vt.descuentos, 0) AS descuentos,
                CAST(ISNULL(dc.total_declarado, (ISNULL(t.efectivo, 0) + ISNULL(t.tarjeta, 0) + ISNULL(t.vales, 0) + ISNULL(t.credito, 0))) AS DECIMAL(12,2)) AS declarado
            FROM turnos t
            LEFT JOIN (
                SELECT 
                    idturno, 
                    COUNT(*) AS cuentas, 
                    ISNULL(MIN(TRY_CAST(numcheque AS INT)), 0) AS folio_inicial,
                    ISNULL(MAX(TRY_CAST(numcheque AS INT)), 0) AS folio_final,
                    CAST(SUM(total) AS DECIMAL(12,2)) AS ventas_brutas, 
                    CAST(ISNULL(SUM(ISNULL(totalsindescuento, total) - total), 0) AS DECIMAL(12,2)) AS descuentos
                FROM (
                    SELECT idturno, total, totalsindescuento, numcheque FROM cheques WHERE cancelado = 0
                    UNION ALL
                    SELECT idturno, total, totalsindescuento, numcheque FROM tempcheques
                ) c_all
                GROUP BY idturno
            ) vt ON t.idturno = vt.idturno
            LEFT JOIN (
                SELECT idturno, CAST(SUM(importedeclarado) AS DECIMAL(12,2)) AS total_declarado
                FROM declaracioncajero GROUP BY idturno
            ) dc ON t.idturno = dc.idturno
            ${whereClause}
            ORDER BY t.idturno DESC;
        `;

        const rows = await executePosQuery(restaurant, sql, 'cortes_list');
        const cortes = (rows || []).map(r => ({
            idturno: r.idturno,
            apertura: r.apertura,
            cierre: r.cierre,
            estado: r.estado,
            cajero: r.cajero,
            cuentas: Number(r.cuentas || 0),
            folio_inicial: Number(r.folio_inicial || 0),
            folio_final: Number(r.folio_final || 0),
            ventas_brutas: Number(r.ventas_brutas || 0),
            descuentos: Number(r.descuentos || 0),
            declarado: Number(r.declarado || 0)
        }));

        res.status(200).json({ success: true, data: cortes });
    } catch (error) {
        console.error('[POS-Service] Error en cortes_list:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ==================================================================
// 2. DETALLE DE CORTE HISTÓRICO O EN CURSO (/cortes/:idturno)
// ==================================================================
app.get('/dashboard/:restaurantId/cortes/:idturno', authenticateToken, async (req, res) => {
    const { restaurantId, idturno } = req.params;

    try {
        const restaurantServiceUrl = process.env.RESTAURANT_SERVICE_URL || 'http://restaurant-service:4002';
        const resp = await fetch(`${restaurantServiceUrl}/internal/data/${restaurantId}`, {
            headers: { 'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY }
        });
        const restaurantData = await resp.json();

        if (!resp.ok || !restaurantData.success) {
            return res.status(404).json({ success: false, message: 'Restaurante no encontrado.' });
        }
        const restaurant = restaurantData.restaurant;
        if (!isOwnerOrSuperAdmin(restaurant, req.user)) {
            return res.status(403).json({ success: false, message: 'No tienes permiso para acceder a este restaurante.' });
        }

        const parsedTurno = parseInt(idturno, 10);
        const turnoFilter = isNaN(parsedTurno) 
            ? '(SELECT TOP 1 idturno FROM turnos ORDER BY idturno DESC)' 
            : `${parsedTurno}`;

        const sql = `
            DECLARE @turno INT = ${turnoFilter};

            -- 1. INFO GENERAL DEL TURNO
            SELECT 
                'INFO' AS seccion,
                CAST(t.idturno AS VARCHAR(50)) AS col1,
                ISNULL(NULLIF(LTRIM(RTRIM(t.cajero)), ''), 'Caja') AS col2,
                CONVERT(VARCHAR(25), t.apertura, 126) AS col3,
                CONVERT(VARCHAR(25), t.cierre, 126) AS col4,
                CAST(ISNULL(t.fondo, 0) AS DECIMAL(12,2)) AS num1,
                CASE WHEN t.cierre IS NULL THEN 1 ELSE 0 END AS num2
            FROM turnos t WHERE t.idturno = @turno

            UNION ALL

            -- 2. VENTAS, FOLIOS REALES (NUMCHEQUE) Y DESCUENTOS
            SELECT 
                'VENTAS' AS seccion,
                CAST(COUNT(numcheque) AS VARCHAR(50)) AS col1,
                CAST(ISNULL(MIN(TRY_CAST(numcheque AS INT)), 0) AS VARCHAR(50)) AS col2,
                CAST(ISNULL(MAX(TRY_CAST(numcheque AS INT)), 0) AS VARCHAR(50)) AS col3,
                '' AS col4,
                CAST(ISNULL(SUM(total), 0) AS DECIMAL(12,2)) AS num1,
                CAST(ISNULL(SUM(ISNULL(totalsindescuento, total) - total), 0) AS DECIMAL(12,2)) AS num2
            FROM (
                SELECT numcheque, total, totalsindescuento FROM cheques WHERE idturno = @turno AND cancelado = 0
                UNION ALL
                SELECT numcheque, total, totalsindescuento FROM tempcheques WHERE idturno = @turno AND cancelado = 0
            ) vt

            UNION ALL

            -- 3. CANCELACIONES
            SELECT 
                'CANCELACIONES' AS seccion,
                CAST(COUNT(*) AS VARCHAR(50)) AS col1,
                '' AS col2, '' AS col3, '' AS col4,
                CAST(ISNULL(SUM(cantidad * precio), 0) AS DECIMAL(12,2)) AS num1,
                0 AS num2
            FROM cancela 
            WHERE foliocheque IN (
                SELECT folio FROM cheques WHERE idturno = @turno
                UNION ALL
                SELECT folio FROM tempcheques WHERE idturno = @turno
            )

            UNION ALL

            -- 4. FORMAS DE PAGO Y PROPINAS (CHEQUESPAGOS + TEMPCHEQUESPAGOS)
            SELECT 
                'PAGOS' AS seccion,
                p_all.descripcion AS col1,
                CAST(p_all.tipo_fp AS VARCHAR(10)) AS col2,
                '' AS col3, '' AS col4,
                CAST(SUM(p_all.importe) AS DECIMAL(12,2)) AS num1,
                CAST(SUM(p_all.propina) AS DECIMAL(12,2)) AS num2
            FROM (
                SELECT 
                    ISNULL(fp.descripcion, cp.idformadepago) AS descripcion,
                    ISNULL(fp.tipo, 1) AS tipo_fp,
                    cp.importe,
                    ISNULL(cp.propina, 0) AS propina
                FROM chequespagos cp
                LEFT JOIN formasdepago fp ON cp.idformadepago = fp.idformadepago
                WHERE cp.idturno_cierre = @turno OR cp.folio IN (SELECT folio FROM cheques WHERE idturno = @turno AND cancelado = 0)

                UNION ALL

                SELECT 
                    ISNULL(fp.descripcion, tcp.idformadepago) AS descripcion,
                    ISNULL(fp.tipo, 1) AS tipo_fp,
                    tcp.importe,
                    ISNULL(tcp.propina, 0) AS propina
                FROM tempchequespagos tcp
                INNER JOIN tempcheques tc ON tcp.folio = tc.folio
                LEFT JOIN formasdepago fp ON tcp.idformadepago = fp.idformadepago
                WHERE tc.idturno = @turno AND tc.cancelado = 0
            ) p_all
            GROUP BY p_all.descripcion, p_all.tipo_fp

            UNION ALL

            -- 5. DECLARADO POR CAJERO AL CIERRE
            SELECT 
                'DECLARADO' AS seccion,
                ISNULL(NULLIF(LTRIM(RTRIM(descripcion)), ''), idformadepago) AS col1,
                '' AS col2, '' AS col3, '' AS col4,
                CAST(importedeclarado AS DECIMAL(12,2)) AS num1,
                0 AS num2
            FROM declaracioncajero WHERE idturno = @turno

            UNION ALL

            -- 6. MOVIMIENTOS DE CAJA (INCLUYE BANDERA PAGODEPROPINA EN NUM2)
            SELECT 
                'MOVIMIENTOS' AS seccion,
                concepto AS col1,
                CAST(tipo AS VARCHAR(10)) AS col2,
                ISNULL(referencia, '') AS col3,
                CONVERT(VARCHAR(25), fecha, 126) AS col4,
                CAST(importe AS DECIMAL(12,2)) AS num1,
                CAST(ISNULL(pagodepropina, 0) AS DECIMAL(12,2)) AS num2
            FROM movtoscaja WHERE idturno = @turno AND cancelado = 0;
        `;

        const rows = await executePosQuery(restaurant, sql, 'corte_detalle');
        const list = rows || [];

        const info = list.find(r => r.seccion === 'INFO') || {};
        const ventas = list.find(r => r.seccion === 'VENTAS') || {};
        const cancela = list.find(r => r.seccion === 'CANCELACIONES') || {};
        const pagos = list.filter(r => r.seccion === 'PAGOS');
        const declarados = list.filter(r => r.seccion === 'DECLARADO');
        const movimientos = list.filter(r => r.seccion === 'MOVIMIENTOS');

        // Desglose de pagos según tipo en SoftRestaurant (1 = Efectivo, 2 = Tarjeta)
        let efectivo = 0;
        let tarjeta = 0;
        let otrosPagos = 0;

        pagos.forEach(p => {
            const tipoFp = parseInt(p.col2, 10) || 1;
            const imp = Number(p.num1 || 0);

            if (tipoFp === 1) {
                efectivo += imp;
            } else if (tipoFp === 2) {
                tarjeta += imp;
            } else {
                otrosPagos += imp;
            }
        });

        const fondoInicial = Number(info.num1 || 0);
        const ventasBrutas = Number(ventas.num1 || 0);
        const descuentos = Number(ventas.num2 || 0);
        const cancelaciones = Number(cancela.num1 || 0);
        const totalTickets = parseInt(ventas.col1, 10) || 0;
        const folioInicial = ventas.col2 ? parseInt(ventas.col2, 10) : 0;
        const folioFinal = ventas.col3 ? parseInt(ventas.col3, 10) : 0;
        const esTurnoAbierto = Number(info.num2) === 1;

        // Entradas, retiros y propinas pagadas en movtoscaja (tipo 0 = Depósito, tipo 1 = Retiro/Propina)
        let depositosEfectivo = 0;
        let retirosEfectivo = 0;
        let propinasPagadas = 0;

        movimientos.forEach(m => {
            const imp = Number(m.num1 || 0);
            const esPropina = Number(m.num2) === 1;
            if (m.col2 === '0') {
                depositosEfectivo += imp;
            } else if (m.col2 === '1') {
                if (esPropina) {
                    propinasPagadas += imp;
                } else {
                    retirosEfectivo += imp;
                }
            }
        });

        const efectivoFinal = Number((fondoInicial + efectivo + depositosEfectivo - retirosEfectivo - propinasPagadas).toFixed(2));
        const saldoFinal = Number((efectivoFinal + tarjeta + otrosPagos).toFixed(2));

        const payload = {
            turno: {
                idturno: info.col1 || idturno,
                cajero: info.col2 || 'Caja',
                apertura: info.col3,
                cierre: info.col4,
                estado: esTurnoAbierto ? 'ABIERTO' : 'CERRADO',
                fondo_inicial: fondoInicial,
                folio_inicial: folioInicial,
                folio_final: folioFinal
            },
            metricas: {
                ventas_brutas: ventasBrutas,
                ventas_netas: ventasBrutas - descuentos,
                descuentos,
                cancelaciones,
                propinas: propinasPagadas,
                tickets: totalTickets,
                folio_inicial: folioInicial,
                folio_final: folioFinal
            },
            auditoria: {
                folio_inicial: folioInicial,
                folio_final: folioFinal,
                total_tickets: totalTickets,
                cancelaciones
            },
            flujo_caja: {
                entra: {
                    fondo_inicial: fondoInicial,
                    efectivo,
                    tarjeta,
                    depositos: depositosEfectivo
                },
                sale: {
                    retiros: retirosEfectivo,
                    propinas_pagadas: propinasPagadas
                },
                saldo_final: saldoFinal,
                efectivo_final: efectivoFinal
            },
            formas_pago: pagos.map(p => ({
                forma: p.col1,
                importe: Number(p.num1 || 0),
                propina: Number(p.num2 || 0)
            })),
            declarado: declarados.map(d => ({
                forma: d.col1,
                importe: Number(d.num1 || 0)
            })),
            movimientos: movimientos.map(m => ({
                concepto: m.col1,
                tipo: m.col2,
                es_propina: Number(m.num2) === 1,
                referencia: m.col3,
                fecha: m.col4,
                importe: Number(m.num1 || 0)
            }))
        };

        res.status(200).json({ success: true, data: payload });
    } catch (error) {
        console.error('[POS-Service] Error en corte_detalle:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});


// --- ARRANQUE DEL SERVIDOR ---
const PORT = process.env.POS_SERVICE_PORT || 4004;
app.listen(PORT, '0.0.0.0', () => {
    console.log(`🚀 POS-Service (v2 con Agente y Directo) escuchando en el puerto ${PORT}`);
});