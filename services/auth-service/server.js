// --- services/auth-service/server.js (Versión Profesional y Completa) ---

// Carga las variables de entorno para este servicio
require('dotenv').config();
const logger = require('./logger'); // Importa tu nuevo logger

// --- Imports de Librerías ---
const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const { Sequelize, DataTypes, Op, UUIDV4 } = require('sequelize');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto'); // Para generar tokens seguros de un solo uso
const { Resend } = require('resend'); // Para enviar correos transaccionales
const { authenticator } = require('otplib'); // Para generar y verificar códigos 2FA
const qrcode = require('qrcode'); // Para generar códigos QR para 2FA
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const redis = require('redis'); // <-- Asegúrate de que esta línea esté
const cookieParser = require('cookie-parser');
const { sendPushNotification } = require('./utils/pushNotifier'); // Ajusta la ruta relativa si es necesario


const app = express()   ;
app.use(cors());
app.use(bodyParser.json());
app.use(cookieParser()); // Usa el middleware

// --- CONFIGURACIÓN DEL ROUTER PARA CONECTAR CON EL API GATEWAY ---
// El Gateway redirige /api/auth/* hacia aquí, por lo que agrupamos todo en este Router
app.use(passport.initialize());
const authRouter = express.Router();
app.use('/api/auth', authRouter);

// Helper para dominio de cookies compatible con nextmanager.com.mx, nextfactura.com.mx y local
const getCookieOptions = (req, maxAge, extraPath = '/') => {
    const isProduction = process.env.NODE_ENV === 'production';
    let domain;
    if (isProduction) {
        const host = (req.headers['x-forwarded-host'] || req.hostname || '').toLowerCase().split(':')[0];
        if (process.env.COOKIE_DOMAIN) {
            domain = process.env.COOKIE_DOMAIN;
        } else if (host === 'nextmanager.com.mx' || host.endsWith('.nextmanager.com.mx')) {
            domain = '.nextmanager.com.mx';
        } else if (host === 'nextfactura.com.mx' || host.endsWith('.nextfactura.com.mx')) {
            domain = '.nextfactura.com.mx';
        }
    }
    return {
        httpOnly: true,
        secure: isProduction,
        sameSite: 'lax',
        ...(domain ? { domain } : {}),
        path: extraPath,
        maxAge
    };
};


// --- Inicialización de Servicios Externos ---
// Solo inicializa Resend si la API KEY está presente
const resend = process.env.RESEND_API_KEY ? new Resend(process.env.RESEND_API_KEY) : null;

// --- INICIA BLOQUE NUEVO: Conexión a Redis ---
const redisClient = redis.createClient({
    url: process.env.REDIS_URL
});

redisClient.on('error', err => console.error('[Redis] Client Error', err));


// Conectamos una sola vez al iniciar el servidor
redisClient.connect().catch(err => {
    console.error('[Redis] No se pudo conectar a Redis. Las funciones de logout no estarán disponibles.', err);
});

const isGoogleAuthEnabled = Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET);

if (isGoogleAuthEnabled) {
    passport.use(new GoogleStrategy({
        clientID: process.env.GOOGLE_CLIENT_ID,
        clientSecret: process.env.GOOGLE_CLIENT_SECRET,
        callbackURL: process.env.GOOGLE_CALLBACK_URL || '/api/auth/google/callback'
      },
      async (accessToken, refreshToken, profile, done) => {
        try {
            const email = profile.emails?.[0]?.value?.toLowerCase().trim();
            if (!email) {
                return done(new Error('Google no devolvió un correo electrónico válido.'), null);
            }
            const randomPassword = await bcrypt.hash(crypto.randomBytes(32).toString('hex'), 10);
            const [user] = await User.findOrCreate({
                where: { email },
                defaults: {
                    name: profile.displayName || email.split('@')[0],
                    password: randomPassword,
                    isEmailVerified: true // El email de Google ya está verificado
                }
            });
            return done(null, user);
        } catch (error) {
            return done(error, null);
        }
      }
    ));
} else {
    console.warn('[Auth-Service] ⚠️ Autenticación con Google deshabilitada: Faltan credenciales en el .env');
}

// --- Conexión a Base de Datos ---
const useSSL = process.env.NODE_ENV === 'production' || process.env.DB_SSL === 'true';

const sequelize = new Sequelize(process.env.DATABASE_URL, {
    dialect: 'postgres',
    logging: false, // Desactivar logs de SQL en producción
    dialectOptions: {
        ...(useSSL && {
            ssl: { 
                require: true, 
                rejectUnauthorized: false // Requerido para Render / Producción
            }
        })
    }
});

// Preferencias por defecto orientadas a SoftRestaurant
const DEFAULT_NOTIFICATION_PREFERENCES = {
    cancelaciones: true,
    aperturaCajon: true,
    cierreTurno: true,
    descuentosAltos: true,
    metaVenta: false
};

// --- Modelo de Datos: User (Expandido para características profesionales) ---
const User = sequelize.define('User', {
    id: { type: DataTypes.UUID, defaultValue: UUIDV4, primaryKey: true },
    name: { type: DataTypes.STRING, allowNull: true },
    email: { type: DataTypes.STRING, allowNull: false, unique: true, validate: { isEmail: true } },
    password: { type: DataTypes.STRING, allowNull: false },
    pushToken: { type: DataTypes.STRING, allowNull: true },
    restaurantName: { type: DataTypes.STRING, allowNull: true },
    phoneNumber: { type: DataTypes.STRING, allowNull: true },
    role: { type: DataTypes.STRING, defaultValue: 'RestaurantOwners' },
    // Campos para restablecimiento de contraseña
    passwordResetToken: { type: DataTypes.STRING, allowNull: true },
    passwordResetExpires: { type: DataTypes.DATE, allowNull: true },
    // Campos para 2FA
    twoFactorSecret: { type: DataTypes.STRING, allowNull: true },
    isTwoFactorEnabled: { type: DataTypes.BOOLEAN, defaultValue: false },
    // Para Verificación de Correo Electrónico
    isEmailVerified: {
        type: DataTypes.BOOLEAN,
        defaultValue: false
    },
    emailVerificationToken: {
        type: DataTypes.STRING,
        allowType: true
    },

    // Para Magic Links
    magicLinkToken: {
        type: DataTypes.STRING,
        allowNull: true
    },
    magicLinkExpires: {
        type: DataTypes.DATE,
        allowNull: true
    },
    notificationPreferences: {
        type: DataTypes.JSONB,
        defaultValue: {
            salesAlerts: true,
            weeklySummary: true,
            promotions: false,
            reminders: true,
        }
    }
}, { 
    tableName: 'users', 
    timestamps: true 
});

const Role = sequelize.define('Role', {
    name: {
        type: DataTypes.STRING,
        allowNull: false,
        unique: true
    }
}, { timestamps: false });

const Permission = sequelize.define('Permission', {
    name: {
        type: DataTypes.STRING,
        allowNull: false,
        unique: true
    },
    description: {
        type: DataTypes.STRING
    }
}, { timestamps: false });

const AuditLog = sequelize.define('AuditLog', {
    id: { type: DataTypes.UUID, defaultValue: UUIDV4, primaryKey: true },
    userId: { type: DataTypes.UUID, allowNull: true },
    action: { type: DataTypes.STRING, allowNull: false }, // ej: 'LOGIN_SUCCESS', 'PASSWORD_RESET_REQUEST'
    ipAddress: { type: DataTypes.STRING },
    userAgent: { type: DataTypes.STRING },
    details: { type: DataTypes.TEXT }
});

const Plan = sequelize.define('Plan', {
    id: { type: DataTypes.UUID, defaultValue: UUIDV4, primaryKey: true },
    name: { type: DataTypes.STRING, allowNull: false, unique: true },
    price: { type: DataTypes.FLOAT, allowNull: false },
    features: { type: DataTypes.JSONB, allowNull: true }, // Ej: {"reports": true, "users": 5}
    mercadopagoId: { type: DataTypes.STRING, allowNull: true }, // ID del plan en Mercado Pago si se usan suscripciones
    isActive: { type: DataTypes.BOOLEAN, defaultValue: true }
}, { tableName: 'plans', timestamps: true });


const PlanPurchase = sequelize.define('PlanPurchase', {
    id: { type: DataTypes.INTEGER, primaryKey: true, autoIncrement: true },
    userId: { type: DataTypes.UUID, allowNull: false },
    planId: { type: DataTypes.UUID, allowNull: false },
    
    // --- CAMPOS AÑADIDOS ---
    planName: { type: DataTypes.STRING, allowNull: true },
    period: { type: DataTypes.STRING, allowNull: true }, // 'monthly' o 'annually'
    
    origin: { type: DataTypes.STRING, allowNull: false },
    status: { type: DataTypes.STRING, defaultValue: 'pending', allowNull: false },
    price: { type: DataTypes.FLOAT, allowNull: false },
    purchaseDate: { type: DataTypes.DATE },
    expirationDate: { type: DataTypes.DATE },
    paymentId: { type: DataTypes.STRING, allowNull: true, unique: true },
    paymentProvider: { type: DataTypes.STRING, defaultValue: 'mercadopago' },
    preferenceId: { type: DataTypes.STRING, allowNull: true },

    // --- CAMPOS DE TIMBRES ---
    timbres_allocated: {
        type: DataTypes.INTEGER,
        allowNull: false,
        defaultValue: 0
    },
    timbres_used: {
        type: DataTypes.INTEGER,
        allowNull: false,
        defaultValue: 0
    }
}, { tableName: 'plan_purchases', timestamps: true });

const Restaurant = sequelize.define('Restaurant', {
    id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
    userId: { type: DataTypes.UUID, allowNull: false },
    name: { type: DataTypes.STRING, allowNull: false },
    address: { type: DataTypes.STRING },
    logoUrl: { type: DataTypes.STRING },
    subdomain: { type: DataTypes.STRING, unique: true },
    subdomainUrl: { type: DataTypes.STRING },
    // --- NUEVO: Clave única para la autenticación del agente ---
    agentKey: {
        type: DataTypes.UUID,
        defaultValue: DataTypes.UUIDV4, // Se genera una clave única automáticamente
        allowNull: false,
        unique: true
    },
    // --- AÑADE ESTE CAMPO ---
    status: {
        type: DataTypes.STRING,
        allowNull: false,
        defaultValue: 'Activo' // Un buen valor por defecto
    },
    connectionMethod: {
        type: DataTypes.STRING,
        allowNull: false,
        defaultValue: 'direct', // Por defecto, los restaurantes usan conexión directa
        validate: {
            isIn: [['direct', 'agent']] // Solo permite estos dos valores
        }
    },
    connectionHost: { type: DataTypes.STRING },
    connectionPort: { type: DataTypes.STRING },
    connectionUser: { type: DataTypes.STRING },
    connectionPassword: { type: DataTypes.STRING },
    connectionDbName: { type: DataTypes.STRING },    
    vpnUsername: { type: DataTypes.STRING },
    vpnPassword: { type: DataTypes.STRING }
}, {
    tableName: 'restaurants',
    timestamps: true,
    paranoid: true
});


const FiscalData = sequelize.define('FiscalData', {
    id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
    restaurantId: { type: DataTypes.UUID, allowNull: false },
    rfc: { type: DataTypes.STRING },
    businessName: { type: DataTypes.STRING },
    fiscalRegime: { type: DataTypes.STRING },
    csdCertificateUrl: { type: DataTypes.STRING },
     // --- CAMPO AÑADIDO ---
    fiscalAddress: { 
        type: DataTypes.STRING,
        allowNull: false // Se establece como no nulo para coincidir con la BD
    },
    csdKeyUrl: { type: DataTypes.STRING },
    csdPassword: { type: DataTypes.STRING }
}, {
    tableName: 'fiscal_data',
    timestamps: true
});

const RefreshToken = sequelize.define('RefreshToken', {
    id: { type: DataTypes.INTEGER, primaryKey: true, autoIncrement: true },
    userId: { type: DataTypes.UUID, allowNull: false },
    token: { type: DataTypes.TEXT, allowNull: false }, // Guardaremos el token hasheado
    expiresAt: { type: DataTypes.DATE, allowNull: false }
}, { tableName: 'refresh_tokens', timestamps: true });

// Define la relación
User.hasMany(RefreshToken, { foreignKey: 'userId' });
RefreshToken.belongsTo(User, { foreignKey: 'userId' });


// --- Definición de Relaciones ---
User.belongsToMany(Role, { through: 'UserRoles' });
Role.belongsToMany(User, { through: 'UserRoles' });

Role.belongsToMany(Permission, { through: 'RolePermissions' });
Permission.belongsToMany(Role, { through: 'RolePermissions' });
FiscalData.belongsTo(Restaurant, { foreignKey: 'restaurantId' });

// --- INICIO: RELACIONES NUEVAS ---
// Un usuario puede tener muchas compras de planes.
User.hasMany(PlanPurchase, { foreignKey: 'userId' });
PlanPurchase.belongsTo(User, { foreignKey: 'userId' });

// Un usuario puede tener muchos restaurantes.
User.hasMany(Restaurant, { foreignKey: 'userId' });
Restaurant.belongsTo(User, { foreignKey: 'userId' });

// --- RELACIÓN FALTANTE AÑADIDA ---
Plan.hasMany(PlanPurchase, { foreignKey: 'planId' });
PlanPurchase.belongsTo(Plan, { foreignKey: 'planId' });

// --- Funciones Auxiliares ---
async function sendEmail(to, subject, html) {
    if (!resend) {
        console.warn(`[Email] RESEND_API_KEY no configurada. Saltando envío de correo a ${to}`);
        return;
    }
    try {
        await resend.emails.send({
            from: `NextManager <${process.env.EMAIL_FROM || 'onboarding@resend.dev'}>`,
            to,
            subject,
            html,
        });
        console.log(`[Email] Correo enviado exitosamente a ${to}`);
    } catch (error) {
        console.error(`[Email] Error al enviar correo a ${to}:`, error.message);
    }
}

const authenticateToken = async (req, res, next) => {
    // Usamos el logger profesional
    logger.info(`[Auth-Token] Iniciando validación para la ruta: ${req.originalUrl}`);

    // Log para ver las cookies que llegan
    logger.info({ message: "[Auth-Token] Cookies recibidas por el servicio:", cookies: req.cookies });

    const tokenFromHeader = req.headers['authorization']?.split(' ')[1];
    const token = tokenFromHeader || req.cookies.accessToken?.split(' ')[1];

    if (!token) {
        logger.warn(`[Auth-Token] ACCESO DENEGADO: No se encontró token ni en la cabecera ni en las cookies.`);
        return res.status(401).json({ success: false, message: 'Token de acceso no proporcionado.' });
    }

    logger.info(`[Auth-Token] Token encontrado. Intentando verificar...`);
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.user = decoded;
        logger.info(`[Auth-Token] ÉXITO: Token verificado para el usuario ${decoded.id}`);
        return next();
    } catch (err) {
        logger.error(`[Auth-Token] ERROR: La verificación del token falló.`, { errorName: err.name, errorMessage: err.message });
        
        if (err.name === 'TokenExpiredError') {
            return res.status(401).json({ 
                success: false, 
                message: 'Token de acceso expirado.' 
            });
        }

        return res.status(403).json({ success: false, message: 'Token de acceso inválido.' });
    }
};

// --- Middleware de Auditoría ---
const auditTrail = (action) => async (req, res, next) => {
    // Se ejecuta después de que la ruta principal ha terminado
    res.on('finish', () => {
        AuditLog.create({
            action: action,
            userId: req.user ? req.user.id : null,
            ipAddress: req.ip,
            userAgent: req.get('User-Agent'),
            details: `Status: ${res.statusCode}`
        }).catch(err => console.error("Error en AuditLog:", err));
    });
    next();
};

// --- Rutas del Servicio de Autenticación (Asignadas al authRouter) ---

authRouter.post('/test-crash', (req, res) => {
    console.log('[SMOKE TEST] >>> Petición recibida en /test-crash');
    console.log('[SMOKE TEST] >>> Cuerpo de la petición:', req.body);
    res.status(200).json({
        success: true,
        message: '¡ÉXITO! Si ves esto, el servidor base y los middlewares funcionan.',
        received_body: req.body
    });
});

// POST /register
authRouter.post('/register', async (req, res) => {
    const { name, email, password, restaurantName, phoneNumber } = req.body;

    if (!email || !password || !name || !restaurantName) {
        return res.status(400).json({ success: false, message: 'Todos los campos son requeridos.' });
    }
    
    // Transacción atómica para garantizar la creación del usuario y su restaurante
    const transaction = await sequelize.transaction();

    try {
        // 1. Crear el Usuario
        const hashedPassword = await bcrypt.hash(password, 10);
        const user = await User.create({
            name,
            email: email.toLowerCase().trim(),
            password: hashedPassword,
            restaurantName,
            ...(phoneNumber ? { phoneNumber: String(phoneNumber).trim() } : {})
        }, { transaction });

        // 2. Crear la Sucursal/Restaurante vinculado al usuario en la tabla 'restaurants'
        await Restaurant.create({
            userId: user.id,
            name: restaurantName,
            status: 'Activo',
            connectionMethod: 'direct'
        }, { transaction });

        // 3. Generar Tokens (JWT)
        const accessToken = jwt.sign(
            { id: user.id, email: user.email, role: user.role },
            process.env.JWT_SECRET,
            { expiresIn: '15m' }
        );
        const refreshToken = jwt.sign(
            { id: user.id },
            process.env.JWT_REFRESH_SECRET,
            { expiresIn: '7d' }
        );

        // 4. Hashear y Guardar Refresh Token
        const hashedRefreshToken = await bcrypt.hash(refreshToken, 10);
        await RefreshToken.create({
            userId: user.id,
            token: hashedRefreshToken,
            expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)
        }, { transaction });

        // 5. Configurar Cookies
        res.cookie('accessToken', `Bearer ${accessToken}`, getCookieOptions(req, 15 * 60 * 1000));
        res.cookie('refreshToken', refreshToken, getCookieOptions(req, 7 * 24 * 60 * 60 * 1000));

        // 6. Confirmar Transacción
        await transaction.commit();

        const userResponse = user.toJSON();
        delete userResponse.password;

        res.status(201).json({ 
            success: true, 
            message: 'Usuario registrado y sesión iniciada.',
            accessToken: `Bearer ${accessToken}`,
            refreshToken: refreshToken,
            user: userResponse 
        });

    } catch (error) {
        await transaction.rollback();
        
        if (error.name === 'SequelizeUniqueConstraintError') {
            return res.status(409).json({ success: false, message: 'El correo electrónico ya está en uso.' });
        }
        console.error('[Auth-Service /register] Error:', error);
        res.status(500).json({ success: false, message: 'Error interno al registrar el usuario.' });
    }
});

authRouter.get('/health', (req, res) => {
  res.status(200).json({ status: 'ok' });
});


// GET /me
authRouter.get('/me', authenticateToken, async (req, res) => {
    try {
        const user = await User.findByPk(req.user.id, {
            attributes: { exclude: ['password', 'passwordResetToken', 'passwordResetExpires', 'twoFactorSecret'] }
        });
        if (!user) return res.status(404).json({ success: false, message: 'Usuario no encontrado.' });
        res.json({ success: true, user });
    } catch (error) {
        console.error('[Auth-Service /me] Error:', error);
        res.status(500).json({ success: false, message: 'Error interno del servidor.' });
    }
});

// --- Rutas de Gestión de Contraseña ---

// POST /password/change
authRouter.post('/password/change', authenticateToken, async (req, res) => {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword) return res.status(400).json({ success: false, message: 'La contraseña actual y la nueva son requeridas.' });
    
    try {
        const user = await User.findByPk(req.user.id);
        if (!await bcrypt.compare(currentPassword, user.password)) {
            return res.status(401).json({ success: false, message: 'La contraseña actual es incorrecta.' });
        }
        user.password = await bcrypt.hash(newPassword, 10);
        await user.save();
        res.status(200).json({ success: true, message: 'Contraseña actualizada exitosamente.' });
    } catch (error) {
        console.error('[Auth-Service /password/change] Error:', error);
        res.status(500).json({ success: false, message: 'Error interno al cambiar la contraseña.' });
    }
});


// POST /password/forgot
authRouter.post('/password/forgot', async (req, res) => {
    const { email } = req.body || {};
    if (!email || typeof email !== 'string') {
        return res.status(400).json({ success: false, message: 'El correo electrónico es requerido.' });
    }
    try {
        const user = await User.findOne({ where: { email: email.toLowerCase().trim() } });
        if (user) {
            const resetToken = crypto.randomBytes(32).toString('hex');

            user.passwordResetToken = crypto.createHash('sha256').update(resetToken).digest('hex');
            user.passwordResetExpires = Date.now() + 10 * 60 * 1000; // 10 minutos de validez
            await user.save();
            const baseUrl = process.env.CLIENT_URL_PROD || 'https://nextmanager.com.mx';
            const resetUrl = `${baseUrl}/reset-password?token=${resetToken}`;
            const emailHtml = `<h1>Restablecimiento de Contraseña</h1><p>Recibiste este correo porque solicitaste restablecer tu contraseña. Haz clic en el siguiente enlace para continuar:</p><a href="${resetUrl}" style="color: blue;">${resetUrl}</a><p>Si no solicitaste esto, ignora este correo. El enlace expira en 10 minutos.</p>`;
            sendEmail(user.email, 'Restablecimiento de Contraseña para NextManager', emailHtml).catch(console.error);
        }
        res.status(200).json({ success: true, message: 'Si tu correo está registrado, recibirás un enlace para restablecer tu contraseña.' });
    } catch (error) {
        console.error('[Auth-Service /password/forgot] Error:', error);
        res.status(500).json({ success: false, message: 'Error interno del servidor.' });
    }
});

// POST /password/reset
authRouter.post('/password/reset', async (req, res) => {
    const { token, password } = req.body;
    if (!token || !password) return res.status(400).json({ success: false, message: 'El token y la nueva contraseña son requeridos.' });
    
    const hashedToken = crypto.createHash('sha256').update(token).digest('hex');
    try {
        const user = await User.findOne({ 
            where: { 
                passwordResetToken: hashedToken,
                passwordResetExpires: { [Op.gt]: Date.now() } 
            } 
        });
        if (!user) return res.status(400).json({ success: false, message: 'El token es inválido o ha expirado.' });

        user.password = await bcrypt.hash(password, 10);
        user.passwordResetToken = null;
        user.passwordResetExpires = null;
        await user.save();
        res.status(200).json({ success: true, message: 'Tu contraseña ha sido restablecida exitosamente.' });
    } catch (error) {
        console.error('[Auth-Service /password/reset] Error:', error);
        res.status(500).json({ success: false, message: 'Error interno del servidor.' });
    }
});

// ============================================================================
// POST /refresh-token
// ============================================================================
authRouter.post('/refresh-token', async (req, res) => {
    const incomingRefreshToken = req.body?.refreshToken || req.cookies?.refreshToken;

    if (!incomingRefreshToken) {
        return res.status(401).json({ success: false, message: 'No se proporcionó token de refresco.' });
    }

    try {
        const cleanRefreshToken = incomingRefreshToken.startsWith('Bearer ')
            ? incomingRefreshToken.slice(7).trim()
            : incomingRefreshToken.trim();

        const decoded = jwt.verify(cleanRefreshToken, process.env.JWT_REFRESH_SECRET);
        const userId = decoded.id;

        const userTokens = await RefreshToken.findAll({ where: { userId } });
        if (!userTokens.length) {
            return res.status(401).json({ success: false, message: 'Token de refresco no encontrado.' });
        }

        let validTokenFound = false;
        for (const tokenRecord of userTokens) {
            const isMatch = await bcrypt.compare(cleanRefreshToken, tokenRecord.token);
            if (isMatch && new Date(tokenRecord.expiresAt) > new Date()) {
                validTokenFound = true;
                break;
            }
        }

        if (!validTokenFound) {
            return res.status(401).json({ success: false, message: 'Token de refresco inválido o expirado.' });
        }

        // Asegurar que email y role existan aunque el refreshToken solo guardara el id
        let userEmail = decoded.email;
        let userRole = decoded.role;
        if (!userEmail || !userRole) {
            const user = await User.findByPk(userId, { attributes: ['id', 'email', 'role'] });
            if (user) {
                userEmail = user.email;
                userRole = user.role;
            }
        }

        const accessTokenPayload = { id: userId, email: userEmail, role: userRole };
        const newAccessToken = jwt.sign(accessTokenPayload, process.env.JWT_SECRET, { expiresIn: '15m' });

        // Actualizar también la cookie accessToken por si la app usa cookies
        res.cookie('accessToken', `Bearer ${newAccessToken}`, getCookieOptions(req, 15 * 60 * 1000));

        return res.status(200).json({
            success: true,
            accessToken: `Bearer ${newAccessToken}`
        });

    } catch (error) {
        console.warn('[Auth-Service /refresh-token] Token expirado o inválido:', error.message);
        // Limpiar cookies expiradas para que el cliente no las siga reenviando
        res.clearCookie('accessToken', { path: '/' });
        res.clearCookie('refreshToken', { path: '/' });
        res.clearCookie('refreshToken', { path: '/api/auth/refresh-token' });

        return res.status(401).json({ success: false, message: 'Token de refresco inválido o expirado.' });
    }
});

// GET /notifications/settings
authRouter.get('/notifications/settings', authenticateToken, async (req, res) => {
    try {
        const user = await User.findByPk(req.user.id, {
            attributes: ['notificationPreferences']
        });
        if (!user) {
            return res.status(404).json({ success: false, message: 'Usuario no encontrado.' });
        }
        
        // Si el usuario nunca ha guardado preferencias, devolver las por defecto
        const settings = user.notificationPreferences || DEFAULT_NOTIFICATION_PREFERENCES;
        
        res.status(200).json({ success: true, settings });
    } catch (error) {
        console.error('[Auth] Error al obtener preferencias:', error);
        res.status(500).json({ success: false, message: 'Error al obtener las preferencias.' });
    }
});

// PUT /notifications/settings
authRouter.put('/notifications/settings', authenticateToken, async (req, res) => {
    const newSettings = req.body;
    try {
        const [updatedCount] = await User.update(
            { notificationPreferences: newSettings },
            { where: { id: req.user.id } }
        );
        if (updatedCount === 0) {
            return res.status(404).json({ success: false, message: 'Usuario no encontrado.' });
        }
        res.status(200).json({ success: true, message: 'Preferencias actualizadas.' });
    } catch (error) {
        console.error('[Auth] Error al actualizar preferencias:', error);
        res.status(500).json({ success: false, message: 'Error al actualizar las preferencias.' });
    }
});

// POST /notifications/test-push (ENDPOINT DE PRUEBA)
authRouter.post('/notifications/test-push', authenticateToken, async (req, res) => {
    try {
        const user = await User.findByPk(req.user.id);
        if (!user || !user.pushToken) {
            return res.status(400).json({ 
                success: false, 
                message: 'El usuario no tiene un pushToken registrado en el sistema.' 
            });
        }

        const result = await sendPushNotification(
            user.pushToken,
            '🔔 Prueba de Notificación',
            '¡Tu sistema NextFactura está conectado y listo para recibir alertas!',
            { tipo: 'TEST', timestamp: new Date().toISOString() }
        );

        return res.status(200).json({ success: true, result });
    } catch (error) {
        console.error('[Auth] Error en test-push:', error);
        return res.status(500).json({ success: false, message: error.message });
    }
});

// POST /notifications/register-token (NUEVO: Guarda el token de Expo del teléfono)
authRouter.post('/notifications/register-token', authenticateToken, async (req, res) => {
    const { pushToken } = req.body;

    if (!pushToken) {
        return res.status(400).json({ success: false, message: 'pushToken es requerido.' });
    }

    try {
        await User.update(
            { pushToken },
            { where: { id: req.user.id } }
        );
        res.status(200).json({ success: true, message: 'Push token registrado correctamente.' });
    } catch (error) {
        console.error('[Auth] Error guardando pushToken:', error);
        res.status(500).json({ success: false, message: 'Error al registrar token de notificación.' });
    }
});

// --- Rutas para Social Login (rutas reales: /api/auth/google y /api/auth/google/callback) ---
authRouter.get('/google', (req, res, next) => {
    if (!isGoogleAuthEnabled) {
        return res.status(503).json({ success: false, message: 'El inicio de sesión con Google no está configurado en el servidor.' });
    }
    return passport.authenticate('google', { scope: ['profile', 'email'] })(req, res, next);
});

authRouter.get('/google/callback', (req, res, next) => {
    if (!isGoogleAuthEnabled) {
        return res.redirect(`${process.env.CLIENT_URL_PROD || ''}/login?error=google_disabled`);
    }
    return passport.authenticate('google', { session: false, failureRedirect: `${process.env.CLIENT_URL_PROD || ''}/login?error=google_failed` })(req, res, next);
}, async (req, res) => {
    try {
        const accessToken = jwt.sign(
            { id: req.user.id, email: req.user.email, role: req.user.role },
            process.env.JWT_SECRET,
            { expiresIn: '15m' }
        );
        const refreshToken = jwt.sign(
            { id: req.user.id },
            process.env.JWT_REFRESH_SECRET,
            { expiresIn: '7d' }
        );
        const hashedRefreshToken = await bcrypt.hash(refreshToken, 10);
        await RefreshToken.create({
            userId: req.user.id,
            token: hashedRefreshToken,
            expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)
        });

        res.cookie('accessToken', `Bearer ${accessToken}`, getCookieOptions(req, 15 * 60 * 1000));
        res.cookie('refreshToken', refreshToken, getCookieOptions(req, 7 * 24 * 60 * 60 * 1000));
        res.redirect(`${process.env.CLIENT_URL_PROD || ''}/dashboard`);
    } catch (error) {
        console.error('[Auth-Service /google/callback] Error:', error);
        res.redirect(`${process.env.CLIENT_URL_PROD || ''}/login?error=google_error`);
    }
});

// POST /login
authRouter.post('/login', async (req, res) => {
    const { email, password } = req.body || {};
    if (!email || !password) {
        return res.status(400).json({ success: false, message: 'Correo electrónico y contraseña requeridos.' });
    }
    
    try {
        const user = await User.findOne({ where: { email: email.toLowerCase().trim() } });
        if (!user) {
            return res.status(401).json({ success: false, message: 'Credenciales inválidas.' });
        }
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(401).json({ success: false, message: 'Credenciales inválidas.' });
        }

        // 1. Generación de Tokens
        const accessToken = jwt.sign(
            { id: user.id, email: user.email, role: user.role },
            process.env.JWT_SECRET,
            { expiresIn: '15m' }
        );
        const refreshToken = jwt.sign(
            { id: user.id },
            process.env.JWT_REFRESH_SECRET,
            { expiresIn: '7d' }
        );

        // 2. Hashear y Guardar el Refresh Token en la Base de Datos
        const hashedRefreshToken = await bcrypt.hash(refreshToken, 10);
        const expirationDate = new Date();
        expirationDate.setDate(expirationDate.getDate() + 7);

        await RefreshToken.create({
            userId: user.id,
            token: hashedRefreshToken,
            expiresAt: expirationDate
        });

        // 3. Establecer las Cookies Seguras para la Web
        res.cookie('accessToken', `Bearer ${accessToken}`, getCookieOptions(req, 15 * 60 * 1000));
        res.cookie('refreshToken', refreshToken, getCookieOptions(req, 7 * 24 * 60 * 60 * 1000));

        const userResponse = user.toJSON();
        delete userResponse.password;
        
        res.json({ 
            success: true, 
            accessToken: `Bearer ${accessToken}`, 
            refreshToken: refreshToken,
            user: userResponse
        });

    } catch (error) {
        console.error(`[Auth-Service /login] ERROR:`, error);
        res.status(500).json({ success: false, message: 'Error interno del servidor.' });
    }
});

// --- Rutas de Autenticación de Dos Factores (2FA) ---

// POST /2fa/setup
authRouter.post('/2fa/setup', authenticateToken, async (req, res) => {
    try {
        const user = await User.findByPk(req.user.id);
        const secret = authenticator.generateSecret();
        user.twoFactorSecret = secret;
        await user.save();
        const otpAuthUrl = authenticator.keyuri(user.email, 'NextManager', secret);
        const qrCodeDataUrl = await qrcode.toDataURL(otpAuthUrl);
        res.json({ success: true, qrCodeDataUrl, secret });
    } catch (error) {
        console.error('[Auth-Service /2fa/setup] Error:', error);
        res.status(500).json({ success: false, message: 'Error al iniciar la configuración de 2FA.' });
    }
});

// POST /2fa/verify
authRouter.post('/2fa/verify', authenticateToken, async (req, res) => {
    const { token } = req.body;
    try {
        const user = await User.findByPk(req.user.id);
        if (!user || !user.twoFactorSecret) return res.status(400).json({ success: false, message: 'La configuración de 2FA no se ha iniciado.' });
        
        if (!authenticator.verify({ token, secret: user.twoFactorSecret })) {
            return res.status(400).json({ success: false, message: 'Código de verificación inválido.' });
        }
        user.isTwoFactorEnabled = true;
        await user.save();
        res.json({ success: true, message: 'La autenticación de dos factores ha sido activada.' });
    } catch (error) {
        console.error('[Auth-Service /2fa/verify] Error:', error);
        res.status(500).json({ success: false, message: 'Error al verificar el código.' });
    }
});

// POST /2fa/validate (requiere contraseña válida además del código TOTP para evitar bypass)
authRouter.post('/2fa/validate', async (req, res) => {
    const { email, password, token } = req.body || {};
    if (!email || !password || !token) {
        return res.status(400).json({ success: false, message: 'Correo, contraseña y código 2FA son requeridos.' });
    }
    try {
        const user = await User.findOne({ where: { email: email.toLowerCase().trim() } });
        if (!user || !user.isTwoFactorEnabled) return res.status(401).json({ success: false, message: '2FA no está habilitado para este usuario.' });

        const passwordValid = await bcrypt.compare(password, user.password);
        if (!passwordValid) {
            return res.status(401).json({ success: false, message: 'Credenciales inválidas.' });
        }
        
        if (!authenticator.verify({ token, secret: user.twoFactorSecret })) {
            return res.status(401).json({ success: false, message: 'Código de autenticación inválido.' });
        }
        const tokenPayload = { id: user.id, email: user.email, role: user.role };
        const sessionToken = jwt.sign(tokenPayload, process.env.JWT_SECRET, { expiresIn: process.env.JWT_EXPIRES_IN || '7d' });
        res.json({ success: true, token: `Bearer ${sessionToken}` });
    } catch (error) {
        console.error('[Auth-Service /2fa/validate] Error:', error);
        res.status(500).json({ success: false, message: 'Error interno del servidor.' });
    }
});

// GET /account-details
authRouter.get('/account-details', authenticateToken, async (req, res) => {
    try {
        const userId = req.user.id;
        logger.info(`[Auth-Service /account-details] v2.0 - Buscando datos completos para el usuario: ${userId}`);

        const [user, activeSubscription, restaurants] = await Promise.all([
            User.findByPk(userId, {
                attributes: { exclude: ['password', 'passwordResetToken', 'passwordResetExpires', 'twoFactorSecret', 'emailVerificationToken', 'magicLinkToken', 'magicLinkExpires'] }
            }),
            PlanPurchase.findOne({ where: { userId: userId, status: 'active' } }),
            Restaurant.findAll({ 
                where: { userId: userId },
                attributes: ['id', 'name', 'agentKey'] 
            })
        ]);

        if (!user) {
            logger.warn(`[Auth-Service /account-details] v2.0 - Usuario ${userId} no encontrado.`);
            return res.status(404).json({ success: false, message: 'Usuario no encontrado.' });
        }

        let fiscalData = null;
        if (restaurants && restaurants.length > 0) {
            const primaryRestaurantId = restaurants[0].id;
            fiscalData = await FiscalData.findOne({ where: { restaurantId: primaryRestaurantId } });
        }

        const allocated = activeSubscription ? Number(activeSubscription.timbres_allocated || 0) : 0;
        const used = activeSubscription ? Number(activeSubscription.timbres_used || 0) : 0;
        const usagePercentage = allocated > 0 ? Math.min(100, Math.round((used / allocated) * 100)) : 0;

        const accountData = {
            // Campos aditivos en raíz para compatibilidad web (sin afectar nextmanager)
            role: user.role,
            emailVerified: Boolean(user.isEmailVerified),
            isTwoFactorEnabled: Boolean(user.isTwoFactorEnabled),
            profile: {
                id: user.id,
                name: user.name,
                email: user.email,
                role: user.role,
                emailVerified: Boolean(user.isEmailVerified),
                avatarUrl: user.avatarUrl || `https://ui-avatars.com/api/?name=${encodeURIComponent(user.name || user.email)}&background=random`,
                memberSince: user.createdAt,
            },
            billing: {
                rfc: fiscalData ? fiscalData.rfc : 'No disponible',
                razonSocial: fiscalData ? (fiscalData.businessName || 'No disponible') : 'No disponible',
                fiscalAddress: fiscalData ? fiscalData.fiscalAddress : 'No disponible',
                paymentMethod: activeSubscription ? (activeSubscription.paymentProvider || activeSubscription.paymentMethod || 'MercadoPago') : 'No disponible',
                nextBillingDate: activeSubscription ? activeSubscription.expirationDate : 'No disponible',
            },
            plan: {
                name: activeSubscription ? activeSubscription.planName : 'Sin Plan Activo',
                price: activeSubscription ? activeSubscription.price : 0,
                period: activeSubscription ? activeSubscription.period : 'N/A',
                nextBillingDate: activeSubscription ? activeSubscription.expirationDate : null,
                usageCount: used,
                usageLimit: allocated,
                usagePercentage: String(usagePercentage),
            },
            restaurants: restaurants || []
        };

        logger.info(`[Auth-Service /account-details] v2.0 - DATOS CONSTRUIDOS. Nombre del plan: ${accountData.plan.name}`);

        res.json({ success: true, data: accountData });

    } catch (error) {
        logger.error('[Auth-Service /account-details] v2.0 - Error:', { error: error.message, stack: error.stack });
        res.status(500).json({ success: false, message: 'Error interno del servidor al obtener los datos de la cuenta.' });
    }
});

// ============================================================================
// POST /logout (SIN authenticateToken obligatorio para evitar bucles con tokens expirados)
// ============================================================================
authRouter.post('/logout', async (req, res) => {
    try {
        // 1. Intentar extraer el token de cabeceras o cookies (si aún existe)
        const authHeader = req.headers['authorization'];
        const rawCookieToken = req.cookies?.accessToken;
        const tokenSource = authHeader || rawCookieToken;

        if (tokenSource) {
            const token = tokenSource.startsWith('Bearer ') 
                ? tokenSource.slice(7).trim() 
                : tokenSource.trim();

            try {
                // Verificar ignorando expiración por si acaso, o solo revocar si aún tiene vida útil
                const decoded = jwt.verify(token, process.env.JWT_SECRET, { ignoreExpiration: true });
                const jti = decoded?.jti;
                const exp = decoded?.exp;
                const remainingTime = exp ? exp - Math.floor(Date.now() / 1000) : 0;

                if (redisClient?.isOpen && jti && remainingTime > 0) {
                    await redisClient.set(`blacklist:${jti}`, 'revoked', { EX: remainingTime });
                    logger.info(`[Auth-Logout] Token ${jti} añadido a la lista negra.`);
                }
            } catch (tokenErr) {
                // Si el token es inválido o malformado, lo ignoramos y permitimos el logout
                logger.info('[Auth-Logout] Logout solicitado con token expirado o sin token válido.');
            }
        }

        // Revocar refresh token en DB si se envió en cookie o body
        const incomingRefresh = req.body?.refreshToken || req.cookies?.refreshToken;
        if (incomingRefresh) {
            try {
                const cleanRefresh = incomingRefresh.startsWith('Bearer ') ? incomingRefresh.slice(7).trim() : incomingRefresh.trim();
                const decodedRefresh = jwt.verify(cleanRefresh, process.env.JWT_REFRESH_SECRET, { ignoreExpiration: true });
                if (decodedRefresh?.id) {
                    const tokens = await RefreshToken.findAll({ where: { userId: decodedRefresh.id } });
                    for (const record of tokens) {
                        if (await bcrypt.compare(cleanRefresh, record.token)) {
                            await record.destroy();
                            break;
                        }
                    }
                }
            } catch (_) {
                // Ignorar errores al limpiar refresh token
            }
        }

        // 2. Limpiar cookies tanto en raíz como en subrutas
        res.cookie('accessToken', '', getCookieOptions(req, 0, '/'));
        res.cookie('refreshToken', '', getCookieOptions(req, 0, '/'));
        res.cookie('refreshToken', '', getCookieOptions(req, 0, '/api/auth/refresh-token'));

        return res.status(200).json({ success: true, message: 'Sesión cerrada exitosamente.' });

    } catch (error) {
        logger.error('[Auth-Service /logout] Error:', error);
        // Incluso ante un fallo inesperado, respondemos 200 para que la app móvil no se bloquee
        return res.status(200).json({ success: true, message: 'Sesión finalizada.' });
    }
});

// --- ARRANQUE DEL SERVIDOR (VERSIÓN ROBUSTA) ---
const PORT = process.env.AUTH_SERVICE_PORT || 3001;

const startServer = async () => {
    try {
        // 1. Solo verifica que la conexión a la base de datos funciona.
        await sequelize.authenticate();
        console.log(`[Service] Conexión con la base de datos establecida exitosamente.`);

        // 2. Inicia el servidor Express para escuchar peticiones inmediatamente
        app.listen(PORT, () => {
            logger.info(`🚀 Service escuchando en el puerto ${PORT}`);
        });
    } catch (error) {
        logger.error('Error catastrófico al iniciar', { 
            service: 'auth-service', 
            error: error.message, 
            stack: error.stack 
        });
    }
};

startServer();