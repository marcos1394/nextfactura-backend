// services/api-gateway/server.js
const express = require('express');
const cors = require('cors');
const { createProxyMiddleware } = require('http-proxy-middleware');

const app = express();

// --- Middlewares estándar (Permite Web y Apps Móviles en redes 4G/5G) ---
const extraOrigins = (process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map(o => o.trim())
    .filter(Boolean);

const isAllowedOrigin = (origin) => {
    if (!origin) return true; // Apps móviles (React Native / nextmanager) o llamadas sin Origin
    const staticAllowed = [
        'https://www.nextmanager.com.mx',
        'https://nextmanager.com.mx',
        'https://www.nextfactura.com.mx',
        'https://nextfactura.com.mx',
        ...extraOrigins,
    ];
    if (staticAllowed.includes(origin)) return true;

    try {
        const parsed = new URL(origin);
        const host = parsed.hostname.toLowerCase();
        if (
            host === 'nextmanager.com.mx' || host.endsWith('.nextmanager.com.mx') ||
            host === 'nextfactura.com.mx' || host.endsWith('.nextfactura.com.mx')
        ) {
            return true;
        }
        if (process.env.NODE_ENV !== 'production' && (host === 'localhost' || host === '127.0.0.1')) {
            return true;
        }
    } catch (_) {
        return false;
    }
    return false;
};

app.use(cors({
    origin: function (origin, callback) {
        if (isAllowedOrigin(origin)) {
            return callback(null, true);
        }
        console.warn(`[Gateway CORS] Origen bloqueado: ${origin}`);
        return callback(new Error('Origen no permitido por CORS'));
    },
    credentials: true
}));

// Bloquear acceso externo a rutas internas de microservicios (/internal/*)
app.use((req, res, next) => {
    if (/\/internal(\/|$)/i.test(req.path)) {
        console.warn(`[Gateway Security] Bloqueado acceso externo a ruta interna: ${req.method} ${req.originalUrl}`);
        return res.status(403).json({ success: false, message: 'Acceso denegado a ruta interna.' });
    }
    next();
});

// --- URLs de los microservicios ---
const AUTH_SERVICE_URL = process.env.AUTH_SERVICE_URL || 'http://auth-service:3001';
const RESTAURANT_SERVICE_URL = process.env.RESTAURANT_SERVICE_URL || 'http://restaurant-service:4002';
const PAYMENT_SERVICE_URL = process.env.PAYMENT_SERVICE_URL || 'http://payment-service:4003';
const PAC_SERVICE_URL = process.env.PAC_SERVICE_URL || 'http://pac-service:3005';
const POS_SERVICE_URL = process.env.POS_SERVICE_URL || 'http://pos-service:4004';
const CONNECTOR_SERVICE_URL = process.env.CONNECTOR_SERVICE_URL || 'http://connector-service:4006';
const NOTIFICATION_SERVICE_URL = process.env.NOTIFICATION_SERVICE_URL || 'http://notification-service:4005';
const CONTENT_SERVICE_URL = process.env.CONTENT_SERVICE_URL || 'http://content-service:4008';

console.log('API Gateway iniciando...');

app.get('/health', (req, res) => res.status(200).json({ status: 'ok' }));

// --- Configuración del Proxy (compatible con http-proxy-middleware v2.x) ---
const createProxyOptions = (targetUrl, route) => {
    // auth-service espera recibir la ruta con /api/auth; los demás microservicios esperan la raíz
    const shouldRewrite = route !== '/auth';

    const options = {
        target: targetUrl,
        changeOrigin: true,
        ws: false, // Se maneja explícitamente en server.on('upgrade') para evitar colisiones HPM
        cookieDomainRewrite: "",
        onProxyReq: (proxyReq, req, res) => {
            console.log(`[Proxy -> Service] Redirigiendo ${req.method} ${req.originalUrl} a ${targetUrl}${proxyReq.path}`);
            if (req.headers && req.headers.authorization) {
                proxyReq.setHeader('authorization', req.headers.authorization);
            }
            if (req.headers && req.headers['x-agent-key']) {
                proxyReq.setHeader('x-agent-key', req.headers['x-agent-key']);
            }
        },
        onProxyReqWs: (proxyReq, req, socket, options, head) => {
            console.log(`[Proxy WS] Redirigiendo WebSocket a ${targetUrl}`);
            if (req.headers && req.headers['x-agent-key']) {
                proxyReq.setHeader('x-agent-key', req.headers['x-agent-key']);
            }
        },
        onProxyRes: (proxyRes, req, res) => {
            // Evitar que Cloudflare o redes móviles (4G/5G) bloqueen el stream en vivo o cacheen respuestas
            if (req.originalUrl && req.originalUrl.includes('stream')) {
                proxyRes.headers['Cache-Control'] = 'no-cache, no-transform';
                proxyRes.headers['X-Accel-Buffering'] = 'no';
            }
            console.log(`[Service -> Gateway] Respuesta de ${targetUrl}${req.originalUrl} | STATUS: ${proxyRes.statusCode}`);
        },
        onError: (err, req, res) => {
            console.error(`[Proxy ERROR] Fallo en ${targetUrl} (${req.originalUrl || req.url}): ${err.message}`);
            if (res && res.writeHead && !res.headersSent) {
                res.writeHead(502, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, message: 'Error de comunicación con el microservicio.' }));
            }
        },
    };

    if (shouldRewrite) {
        options.pathRewrite = {
            [`^/api${route}`]: '',
        };
    }

    return options;
};

// --- Registro de Servicios ---
const services = [
    { route: '/auth', target: AUTH_SERVICE_URL },
    { route: '/restaurants', target: RESTAURANT_SERVICE_URL },
    { route: '/payments', target: PAYMENT_SERVICE_URL },
    { route: '/pac', target: PAC_SERVICE_URL },
    { route: '/pos', target: POS_SERVICE_URL },
    { route: '/connector', target: CONNECTOR_SERVICE_URL },
    { route: '/notifications', target: NOTIFICATION_SERVICE_URL },
    { route: '/content', target: CONTENT_SERVICE_URL },
];

let connectorWsProxy = null;

services.forEach(({ route, target }) => {
    if (target) {
        const apiRoute = `/api${route}`;
        const proxyMiddleware = createProxyMiddleware(createProxyOptions(target, route));
        app.use(apiRoute, proxyMiddleware);

        if (route === '/connector') {
            connectorWsProxy = proxyMiddleware;
        }

        console.log(`[Proxy] Enrutando ${apiRoute} -> ${target}`);
    }
});

const PORT = process.env.API_GATEWAY_PORT || 8080;
const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`🚀 API Gateway escuchando en el puerto ${PORT}`);
});

// Manejo explícito y aislado para la elevación de WebSocket
server.on('upgrade', (req, socket, head) => {
    if (req.url && req.url.startsWith('/api/connector') && connectorWsProxy) {
        connectorWsProxy.upgrade(req, socket, head);
    } else {
        socket.destroy();
    }
});