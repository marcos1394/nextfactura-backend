// --- SERVER.JS CORREGIDO PARA MICROSERVICIO RESTAURANT ---

const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken'); // ⚠️ FALTABA ESTE IMPORT
const fs = require('fs');
const fsPromises = fs.promises;
const path = require('path');
require('dotenv').config();
const pendingRequests = new Map();
const cookieParser = require('cookie-parser');
const semver = require('semver');
const crypto = require('crypto');
const uuidv4 = () => crypto.randomUUID();

// Importar el módulo de archivos seguros
const { 
    setModels,
    secureUpload, 
    servePublicFile, 
    servePrivateFile, 
    createSecureDirectories,
    deleteRestaurantFiles 
} = require('./secure-file-handler');

const redis = require('redis');
const logger = require('./logger');
const { Sequelize, DataTypes, Op, UUIDV4 } = require('sequelize');

// Importar el módulo de cPanel para subdominios
const { createCpanelSubdomain } = require('./cpanelApi');

// =========================================================================
// --- INICIALIZACIÓN DE LA APLICACIÓN, MIDDLEWARES Y CONFIGURACIÓN DEL ROUTER ---
// =========================================================================

const app = express();

// --- MIDDLEWARE CORS MÁS ESPECÍFICO ---
app.use(cors({
    origin: process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(',') : '*',
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(bodyParser.json({ limit: '10mb' })); // Aumentar límite para archivos
app.use(bodyParser.urlencoded({ extended: true, limit: '10mb' }));
app.use(cookieParser()); // <-- Usa el middleware

// Endpoint de salud plano para Docker y monitoreo (Se mantiene en la raíz del contenedor)
app.get('/health', (req, res) => {
    res.status(200).json({ status: 'ok' });
});

// --- CONFIGURACIÓN DEL ROUTER PARA CONECTAR CON EL API GATEWAY ---
// El Gateway redirige /api/restaurants/* hacia aquí, por lo que agrupamos todo en este Router
const restaurantRouter = express.Router();
app.use('/api/restaurants', restaurantRouter);
app.use('/', restaurantRouter); // 👈 PERMITE COMUNICACIÓN INTERNA DIRECTA ENTRE CONTENEDORES

// --- CONEXIÓN A REDIS ---
const redisClient = redis.createClient({
    url: process.env.REDIS_URL || 'redis://localhost:6379'
});

redisClient.on('error', err => console.error('[Redis] Client Error', err));
const subscriber = redisClient.duplicate(); // Cliente duplicado para suscripciones

// El "radioescucha": se suscribe al canal de respuestas.
subscriber.connect().then(() => {
    console.log('[Restaurant-Service] Conectado a Redis como suscriptor.');
    subscriber.subscribe('agent-responses', (message) => {
        try {
            const { correlationId, data, error } = JSON.parse(message);

            // Si tenemos una petición esperando por este ID, la resolvemos
            if (pendingRequests.has(correlationId)) {
                const { resolve, reject } = pendingRequests.get(correlationId);
                if (error) {
                    reject(new Error(error));
                } else {
                    resolve(data);
                }
                // Limpiamos la petición de la "sala de espera"
                pendingRequests.delete(correlationId);
            }
        } catch (e) {
            console.error('[Restaurant-Service] Error procesando mensaje de Redis:', e);
        }
    });
}).catch(err => console.error('[Restaurant-Service] No se pudo conectar a Redis como suscriptor.', err));

// Conectar a Redis con manejo de errores
redisClient.connect().catch(err => {
    console.error('[Redis] No se pudo conectar a Redis. Las funciones de logout no estarán disponibles.', err);
});

// --- CONEXIÓN A BASE DE DATOS ---
const sequelize = new Sequelize(process.env.DATABASE_URL, {
    dialect: 'postgres',
    logging: false,
    dialectOptions: {
        ssl: process.env.NODE_ENV === 'production' ? { 
            require: true, 
            rejectUnauthorized: false 
        } : false
    },
    pool: {
        max: 5,
        min: 0,
        acquire: 30000,
        idle: 10000
    }
});

// --- MODELOS DE DATOS ---
const User = sequelize.define('User', {
    id: { type: DataTypes.UUID, defaultValue: UUIDV4, primaryKey: true },
    name: { type: DataTypes.STRING, allowNull: true },
    email: { type: DataTypes.STRING, allowNull: false, unique: true, validate: { isEmail: true } },
    password: { type: DataTypes.STRING, allowNull: false },
    restaurantName: { type: DataTypes.STRING, allowNull: true },
    phoneNumber: { type: DataTypes.STRING, allowNull: true },
    role: { type: DataTypes.STRING, defaultValue: 'RestaurantOwners' },
    passwordResetToken: { type: DataTypes.STRING, allowNull: true },
    passwordResetExpires: { type: DataTypes.DATE, allowNull: true },
    twoFactorSecret: { type: DataTypes.STRING, allowNull: true },
    isTwoFactorEnabled: { type: DataTypes.BOOLEAN, defaultValue: false },
    isEmailVerified: { type: DataTypes.BOOLEAN, defaultValue: false },
    emailVerificationToken: { type: DataTypes.STRING, allowNull: true },
    magicLinkToken: { type: DataTypes.STRING, allowNull: true },
    magicLinkExpires: { type: DataTypes.DATE, allowNull: true }
}, { 
    tableName: 'users', 
    timestamps: true 
});

const Restaurant = sequelize.define('Restaurant', {
    id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
    userId: { type: DataTypes.UUID, allowNull: false },
    name: { type: DataTypes.STRING, allowNull: false },
    address: { type: DataTypes.STRING },
    logoUrl: { type: DataTypes.STRING },
    subdomain: { type: DataTypes.STRING, unique: true },
    subdomainUrl: { type: DataTypes.STRING },
    agentKey: {
        type: DataTypes.UUID,
        defaultValue: DataTypes.UUIDV4,
        allowNull: false,
        unique: true
    },
    connectionMethod: {
        type: DataTypes.STRING,
        allowNull: false,
        defaultValue: 'agent',
        validate: {
            isIn: [['direct', 'agent']]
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
    paranoid: true,
    sync: false // <--- ¡AÑADE ESTO AQUÍ! Le prohíbe al auth-service alterar esta tabla
});

const FiscalData = sequelize.define('FiscalData', {
    id: { type: DataTypes.UUID, defaultValue: DataTypes.UUIDV4, primaryKey: true },
    restaurantId: { type: DataTypes.UUID, allowNull: false },
    rfc: { type: DataTypes.STRING },
    businessName: { type: DataTypes.STRING },
    fiscalRegime: { type: DataTypes.STRING },
    csdCertificateUrl: { type: DataTypes.STRING },
    fiscalAddress: { 
        type: DataTypes.STRING,
        allowNull: false
    },
    csdKeyUrl: { type: DataTypes.STRING },
    csdPassword: { type: DataTypes.STRING }
}, {
    tableName: 'fiscal_data',
    timestamps: true
});

const PortalConfig = sequelize.define('PortalConfig', {
    id: { type: DataTypes.UUID, defaultValue: UUIDV4, primaryKey: true },
    restaurantId: { type: DataTypes.UUID, allowNull: false, unique: true },
    portalName: {
        type: DataTypes.STRING,
        allowNull: false
    },
    logoUrl: {
        type: DataTypes.STRING,
        field: 'portalLogoUrl' 
    },
    customDomain: {
        type: DataTypes.STRING,
        unique: true
    },
    primaryColor: {
        type: DataTypes.STRING
    },
    secondaryColor: {
        type: DataTypes.STRING
    },
    welcomeMessage: {
        type: DataTypes.TEXT,
        allowNull: true
    },
    showWelcomeMessage: {
        type: DataTypes.BOOLEAN,
        defaultValue: true
    },
    backgroundImage: {
        type: DataTypes.STRING,
        allowNull: true
    }
}, {
    tableName: 'portal_configs',
    timestamps: true
});

setModels({ Restaurant, FiscalData });

// Helper para leer archivos CSD/públicos como Base64 de forma segura
const getFileAsBase64 = async (fileUrl) => {
    if (!fileUrl) throw new Error('URL de archivo CSD no configurada.');
    const filename = path.basename(fileUrl);
    if (!/^[a-zA-Z0-9_\-\.]+$/.test(filename) || filename.includes('..')) {
        throw new Error('Nombre de archivo CSD inválido.');
    }
    const candidates = [
        path.join(__dirname, 'secure_uploads', 'private', filename),
        path.join('/app/secure_uploads/private', filename),
        path.join(__dirname, 'secure_uploads', 'public', filename),
    ];
    for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
            const buffer = await fsPromises.readFile(candidate);
            return buffer.toString('base64');
        }
    }
    throw new Error(`Archivo fiscal no encontrado en disco: ${filename}`);
};

// Helper para mapear nombres de campos de conexión del frontend (dbHost/dbPort) al modelo
const normalizeRestaurantInput = (raw = {}) => {
    const allowed = {};
    const copyIfDefined = (targetKey, ...sourceKeys) => {
        for (const k of sourceKeys) {
            if (raw[k] !== undefined) {
                allowed[targetKey] = raw[k];
                return;
            }
        }
    };
    copyIfDefined('name', 'name');
    copyIfDefined('address', 'address');
    copyIfDefined('connectionMethod', 'connectionMethod');
    copyIfDefined('agentKey', 'agentKey');
    copyIfDefined('connectionHost', 'connectionHost', 'dbHost');
    copyIfDefined('connectionPort', 'connectionPort', 'dbPort');
    copyIfDefined('connectionUser', 'connectionUser', 'dbUser');
    copyIfDefined('connectionPassword', 'connectionPassword', 'dbPassword');
    copyIfDefined('connectionDbName', 'connectionDbName', 'dbName');
    copyIfDefined('vpnUsername', 'vpnUsername');
    copyIfDefined('vpnPassword', 'vpnPassword');
    return allowed;
};

const FiscalRegime = sequelize.define('FiscalRegime', {
    code: { type: DataTypes.STRING, primaryKey: true, allowNull: false },
    description: { type: DataTypes.TEXT, allowNull: false },
    person_type: { type: DataTypes.CHAR(1), allowNull: false }
}, { tableName: 'fiscal_regimes' });

const Role = sequelize.define('Role', {
    name: { type: DataTypes.STRING, allowNull: false, unique: true }
}, { timestamps: false });

const Permission = sequelize.define('Permission', {
    name: { type: DataTypes.STRING, allowNull: false, unique: true },
    description: { type: DataTypes.STRING }
}, { timestamps: false });

const AuditLog = sequelize.define('AuditLog', {
    id: { type: DataTypes.UUID, defaultValue: UUIDV4, primaryKey: true },
    userId: { type: DataTypes.UUID, allowNull: true },
    action: { type: DataTypes.STRING, allowNull: false },
    ipAddress: { type: DataTypes.STRING },
    userAgent: { type: DataTypes.STRING },
    details: { type: DataTypes.TEXT }
});

const Plan = sequelize.define('Plan', {
    id: { type: DataTypes.UUID, defaultValue: UUIDV4, primaryKey: true },
    name: { type: DataTypes.STRING, allowNull: false, unique: true },
    price: { type: DataTypes.FLOAT, allowNull: false },
    features: { type: DataTypes.JSONB, allowNull: true },
    mercadopagoId: { type: DataTypes.STRING, allowNull: true },
    isActive: { type: DataTypes.BOOLEAN, defaultValue: true }
}, { tableName: 'plans', timestamps: true });

const PlanPurchase = sequelize.define('PlanPurchase', {
    id: { type: DataTypes.INTEGER, primaryKey: true, autoIncrement: true },
    userId: { type: DataTypes.UUID, allowNull: false },
    planId: { type: DataTypes.UUID, allowNull: false },
    origin: { type: DataTypes.STRING, allowNull: false },
    status: { type: DataTypes.STRING, defaultValue: 'pending', allowNull: false },
    price: { type: DataTypes.FLOAT, allowNull: false },
    purchaseDate: { type: DataTypes.DATE },
    expirationDate: { type: DataTypes.DATE },
    paymentId: { type: DataTypes.STRING, allowNull: true, unique: true },
    paymentProvider: { type: DataTypes.STRING, defaultValue: 'mercadopago' },
    preferenceId: { type: DataTypes.STRING, allowNull: true }
}, { tableName: 'plan_purchases', timestamps: true });

// --- RELACIONES ---
User.hasMany(Restaurant, { foreignKey: 'userId' });
Restaurant.belongsTo(User, { foreignKey: 'userId' });
Restaurant.hasOne(FiscalData, { foreignKey: 'restaurantId' });
FiscalData.belongsTo(Restaurant, { foreignKey: 'restaurantId' });
Restaurant.hasOne(PortalConfig, { foreignKey: 'restaurantId', onDelete: 'CASCADE' });
PortalConfig.belongsTo(Restaurant, { foreignKey: 'restaurantId' });

const authenticateToken = async (req, res, next) => {
    logger.info(`[Rest-Token] Iniciando validación para la ruta: ${req.originalUrl}`);
    logger.info({ message: "[Rest-Token] Cookies recibidas por el servicio:", cookies: req.cookies });

    const tokenFromHeader = req.headers['authorization']?.split(' ')[1];
    const token = tokenFromHeader || req.cookies.accessToken?.split(' ')[1];

    if (!token) {
        logger.warn(`[Rest-Token] ACCESO DENEGADO: No se encontró token ni en la cabecera ni en las cookies.`);
        return res.status(401).json({ success: false, message: 'Token de acceso no proporcionado.' });
    }

    logger.info(`[Rest-Token] Token encontrado. Intentando verificar...`);
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.user = decoded;
        logger.info(`[Rest-Token] ÉXITO: Token verificado para el usuario ${decoded.id}`);
        return next();
    } catch (err) {
        logger.error(`[Rest-Token] ERROR: La verificación del token falló.`, { errorName: err.name, errorMessage: err.message });
        
        if (err.name === 'TokenExpiredError') {
            return res.status(401).json({ 
                success: false, 
                message: 'Token de acceso expirado.' 
            });
        }
        return res.status(403).json({ success: false, message: 'Token de acceso inválido.' });
    }
};

const authenticateService = (req, res, next) => {
    const secretKey = req.headers['x-internal-secret'];
    if (!secretKey || secretKey !== process.env.INTERNAL_SECRET_KEY) {
        return res.status(403).json({ success: false, message: 'Acceso no autorizado.' });
    }
    next();
};

const buildSecureFileUrl = (filename, isPublic = true, restaurantId = null) => {
    if (!filename) return null;
    const baseUrl = process.env.BASE_URL || 'http://localhost:4002';
    if (isPublic) {
        return `${baseUrl}/api/restaurants/public/${filename}`;
    } else {
        return `${baseUrl}/api/restaurants/restaurants/${restaurantId}/private/${filename}`;
    }
};

const generateSubdomainName = (restaurantName, restaurantId) => {
    let subdomain = restaurantName
        .toLowerCase()
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .replace(/[^a-z0-9]/g, '-')
        .replace(/-+/g, '-')
        .replace(/^-|-$/g, '')
        .substring(0, 20);
    
    if (subdomain.length < 3) {
        subdomain = `restaurant-${restaurantId.substring(0, 8)}`;
    }
    if (/^\d/.test(subdomain)) {
        subdomain = `r-${subdomain}`;
    }
    return subdomain;
};

createSecureDirectories().catch(console.error);

const compareVersions = (v1, v2) => {
    const parts1 = v1.split('.').map(Number);
    const parts2 = v2.split('.').map(Number);
    for (let i = 0; i < Math.max(parts1.length, parts2.length); i++) {
        const val1 = parts1[i] || 0;
        const val2 = parts2[i] || 0;
        if (val1 > val2) return 1;
        if (val1 < val2) return -1;
    }
    return 0;
};

// =========================================================================
// --- RUTAS DEL SERVICIO ENRUTADAS AL RESTAURANT-ROUTER ---
// =========================================================================

// GET /download-connector
restaurantRouter.get('/download-connector', authenticateToken, async (req, res) => {
    try {
        console.log(`[RestaurantService] Buscando última versión por NUMERACIÓN...`);
        const dirPath = '/app/secure_uploads/public';

        if (!fs.existsSync(dirPath)) {
            console.error(`[Error] No existe la carpeta: ${dirPath}`);
            return res.status(500).json({ message: 'Error de configuración.' });
        }

        const files = fs.readdirSync(dirPath)
            .filter(file => file.endsWith('.msi') && file.includes('NextFactura'))
            .map(fileName => {
                const versionMatch = fileName.match(/(\d+\.\d+\.\d+)/);
                return {
                    name: fileName,
                    path: path.join(dirPath, fileName),
                    version: versionMatch ? versionMatch[0] : '0.0.0' 
                };
            });

        files.sort((a, b) => compareVersions(b.version, a.version));

        if (files.length > 0) {
            const latest = files[0];
            console.log(`[RestaurantService] Versión ganadora: ${latest.version} (${latest.name})`);
            
            res.download(latest.path, latest.name, (err) => {
                if (err && !res.headersSent) {
                    console.error('Error enviando archivo:', err);
                    res.status(500).send('Error en la descarga');
                }
            });
        } else {
            res.status(404).json({ message: 'No se encontraron instaladores válidos.' });
        }
    } catch (error) {
        console.error('Error crítico:', error);
        res.status(500).json({ message: 'Error interno.' });
    }
});

// GET /public/latest-installer
restaurantRouter.get('/public/latest-installer', async (req, res) => {
    console.log('[latest-installer] INICIO: Petición recibida.');
    const publicDir = path.join(__dirname, 'secure_uploads', 'public');
    const filePrefix = 'NextFactura-Connector-';
    const fileSuffix = '.msi';
    
    try {
        const allFiles = await fsPromises.readdir(publicDir);
        const installerFiles = allFiles
            .filter(file => file.startsWith(filePrefix) && file.endsWith(fileSuffix))
            .map(file => {
                const versionString = file.slice(filePrefix.length, -fileSuffix.length);
                return { name: file, version: versionString };
            })
            .filter(file => semver.valid(file.version)); 

        if (installerFiles.length === 0) {
            return res.status(404).json({ success: false, message: 'No se encontró ningún instalador.' });
        }

        installerFiles.sort((a, b) => semver.rcompare(a.version, b.version));
        const latestFilename = installerFiles[0].name;

        res.redirect(302, `/api/restaurants/public/${latestFilename}`);
    } catch (error) {
        console.error('[Restaurant-Service /latest-installer] Error fatal:', error);
        res.status(500).json({ success: false, message: 'Error al buscar el último instalador.' });
    }
});

// GET /full-config
restaurantRouter.get('/full-config', authenticateToken, async (req, res) => {
    const userId = req.user.id;
    try {
        const restaurants = await Restaurant.findAll({
            where: { userId: userId },
            include: [
                {
                    model: FiscalData,
                    attributes: { exclude: ['csdPassword'] }
                },
                {
                    model: PortalConfig
                }
            ],
            order: [['createdAt', 'ASC']]
        });

        if (!restaurants || restaurants.length === 0) {
            return res.json({ success: true, restaurants: [], portalConfig: null });
        }

        const formattedData = restaurants.map(r => {
            const fiscal = r.FiscalDatum || r.FiscalData || {};
            return {
                id: r.id,
                name: r.name,
                address: r.address,
                subdomain: r.subdomain,
                subdomainUrl: r.subdomainUrl,
                connectionMethod: r.connectionMethod,
                agentKey: r.agentKey,
                dbHost: r.connectionHost || '',
                dbPort: r.connectionPort || '1433',
                dbName: r.connectionDbName || '',
                dbUser: r.connectionUser || '',
                dbPassword: '',
                rfc: fiscal.rfc || '',
                businessName: fiscal.businessName || '',
                fiscalRegime: fiscal.fiscalRegime || '',
                fiscalAddress: fiscal.fiscalAddress || '',
                csdPassword: '',
                csdCertificateUrl: fiscal.csdCertificateUrl || null,
                csdKeyUrl: fiscal.csdKeyUrl || null
            };
        });

        const primary = restaurants[0];
        const primaryPortal = primary?.PortalConfig;
        const portalConfig = primaryPortal ? {
            portalName: primaryPortal.portalName || '',
            subdomain: primary.subdomain || '',
            primaryColor: primaryPortal.primaryColor || '#2563EB',
            secondaryColor: primaryPortal.secondaryColor || '#1E40AF',
            logoUrl: primaryPortal.logoUrl || primary.logoUrl || '',
            welcomeMessage: primaryPortal.welcomeMessage || 'Bienvenido. Ingresa los datos de tu ticket para generar tu factura al instante.',
            showWelcomeMessage: primaryPortal.showWelcomeMessage !== false,
            backgroundImage: primaryPortal.backgroundImage || ''
        } : {
            portalName: primary?.name || '',
            subdomain: primary?.subdomain || '',
            primaryColor: '#2563EB',
            logoUrl: primary?.logoUrl || '',
            welcomeMessage: 'Bienvenido. Ingresa los datos de tu ticket para generar tu factura al instante.',
            showWelcomeMessage: true,
            backgroundImage: ''
        };

        res.json({ success: true, restaurants: formattedData, portalConfig });
    } catch (error) {
        console.error('[Restaurant-Service /full-config] Error:', error);
        res.status(500).json({ success: false, message: 'Error al obtener la configuración del restaurante.' });
    }
});

// Rutas estáticas de archivos dentro del enrutador
restaurantRouter.get('/public/:filename', servePublicFile);
restaurantRouter.get('/restaurants/:restaurantId/private/:filename', authenticateToken, servePrivateFile);

// POST / (Crear Restaurante)
restaurantRouter.post('/',
    authenticateToken,
    secureUpload.fields([
        { name: 'logo', maxCount: 1 },
        { name: 'csdCertificate', maxCount: 1 },
        { name: 'csdKey', maxCount: 1 }
    ]),
    async (req, res) => {
        const transaction = await sequelize.transaction();
        try {
            const { restaurantData, fiscalData } = req.body;
            const userId = req.user.id;

            if (!restaurantData || !fiscalData) {
                await transaction.rollback();
                return res.status(400).json({ success: false, message: 'Faltan los objetos restaurantData o fiscalData.' });
            }
            
            let parsedRestaurantData = typeof restaurantData === 'string' ? JSON.parse(restaurantData) : restaurantData;
            let parsedFiscalData = typeof fiscalData === 'string' ? JSON.parse(fiscalData) : fiscalData;
            
            const cleanData = (obj) => {
                const newObj = { ...obj };
                Object.keys(newObj).forEach(key => {
                    if (typeof newObj[key] === 'string' && newObj[key].trim() === '') {
                        newObj[key] = null;
                    }
                });
                return newObj;
            };

            parsedRestaurantData = cleanData(normalizeRestaurantInput(parsedRestaurantData));
            parsedFiscalData = cleanData(parsedFiscalData);

            if (!parsedRestaurantData.agentKey) {
                parsedRestaurantData.agentKey = uuidv4();
            }

            if (!parsedRestaurantData.name) {
                await transaction.rollback();
                return res.status(400).json({ success: false, message: 'El nombre del restaurante es requerido.' });
            }

            if (!parsedFiscalData.fiscalAddress) {
                await transaction.rollback();
                return res.status(400).json({ success: false, message: 'La dirección fiscal (fiscalAddress) es requerida.' });
            }

            const newRestaurant = await Restaurant.create({ ...parsedRestaurantData, userId }, { transaction });
            const restaurantId = newRestaurant.id;

            let subdomain = null;
            let subdomainUrl = null;
            let subdomainCreated = false;
            let subdomainMessage = "El subdominio se ha generado.";
            
            try {
                subdomain = generateSubdomainName(parsedRestaurantData.name, restaurantId);
                const existing = await Restaurant.findOne({ where: { subdomain }, transaction });
                if (existing) {
                    subdomain = `${subdomain}-${Math.floor(Math.random() * 1000)}`;
                }
                const rootDomain = process.env.ROOT_DOMAIN || 'nextmanager.com.mx';
                subdomainUrl = `https://${subdomain}.${rootDomain}`;
                await newRestaurant.update({ subdomain, subdomainUrl }, { transaction });
                subdomainCreated = true;
            } catch (subdomainError) {
                subdomainMessage = `Error al crear el subdominio: ${subdomainError.message}`;
            }

            const logoFile = req.files?.logo?.[0];
            const csdCertificateFile = req.files?.csdCertificate?.[0];
            const csdKeyFile = req.files?.csdKey?.[0];

            const logoUrl = logoFile ? buildSecureFileUrl(logoFile.filename, true) : null;
            const csdCertificateUrl = csdCertificateFile ? buildSecureFileUrl(csdCertificateFile.filename, false, restaurantId) : null;
            const csdKeyUrl = csdKeyFile ? buildSecureFileUrl(csdKeyFile.filename, false, restaurantId) : null;
            
            if (logoUrl) {
                await newRestaurant.update({ logoUrl }, { transaction });
            }

            const newFiscalData = await FiscalData.create({ 
                ...parsedFiscalData, 
                restaurantId,
                csdCertificateUrl,
                csdKeyUrl
            }, { transaction });
            
            await transaction.commit();
            
            const safeRestaurant = newRestaurant.toJSON();
            const safeFiscalData = newFiscalData.toJSON();
            delete safeFiscalData.csdPassword;
            
            res.status(201).json({ 
                success: true, 
                restaurant: safeRestaurant, 
                fiscalData: safeFiscalData,
                subdomain: { name: subdomain, url: subdomainUrl, created: subdomainCreated, message: subdomainMessage } 
            });
        } catch (error) {
            await transaction.rollback();
            if (req.files) {
                Object.values(req.files).flat().forEach((file) => {
                    fsPromises.unlink(file.path).catch(() => {});
                });
            }
            res.status(500).json({ success: false, message: error.message || 'Error interno al crear el restaurante.' });
        }
    }
);

// GET /catalogs/fiscal-regimes (El endpoint del error 404 corregido)
restaurantRouter.get('/catalogs/fiscal-regimes', authenticateToken, async (req, res) => {
    try {
        const { type } = req.query;
        let whereClause = {};

        if (type === 'F' || type === 'M') {
            whereClause.person_type = type;
        }

        const regimes = await FiscalRegime.findAll({
            where: whereClause,
            order: [['description', 'ASC']]
        });
        res.status(200).json({ success: true, regimes });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Error al obtener el catálogo.' });
    }
});

// GET /internal/data/:restaurantId
restaurantRouter.get('/internal/data/:restaurantId', authenticateService, async (req, res) => {
    try {
        const restaurant = await Restaurant.findByPk(req.params.restaurantId);
        if (!restaurant) return res.status(404).json({ success: false, message: 'Restaurante no encontrado.' });
        res.status(200).json({ success: true, restaurant });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Error interno.' });
    }
});

// PUT /:restaurantId/portal (Crear o actualizar configuración visual y subdominio del portal)
restaurantRouter.put('/:restaurantId/portal',
    authenticateToken,
    secureUpload.fields([
        { name: 'logo', maxCount: 1 },
        { name: 'backgroundImage', maxCount: 1 }
    ]),
    async (req, res) => {
        const { restaurantId } = req.params;
        const userId = req.user.id;
        const transaction = await sequelize.transaction();

        try {
            const restaurant = await Restaurant.findOne({ where: { id: restaurantId, userId }, transaction });
            if (!restaurant) {
                await transaction.rollback();
                return res.status(404).json({ success: false, message: 'Restaurante no encontrado o no autorizado.' });
            }

            let portalData = req.body.portalData || req.body || {};
            if (typeof portalData === 'string') {
                portalData = JSON.parse(portalData);
            }

            // Actualizar subdominio si cambió y es válido
            if (portalData.subdomain && typeof portalData.subdomain === 'string') {
                const cleanSubdomain = portalData.subdomain.trim().toLowerCase();
                if (cleanSubdomain.length >= 3 && /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(cleanSubdomain) && cleanSubdomain !== restaurant.subdomain) {
                    const taken = await Restaurant.findOne({
                        where: { subdomain: cleanSubdomain, id: { [Op.ne]: restaurant.id } },
                        transaction
                    });
                    if (taken) {
                        await transaction.rollback();
                        return res.status(409).json({ success: false, message: 'Ese subdominio ya está en uso.' });
                    }
                    const rootDomain = process.env.ROOT_DOMAIN || 'nextmanager.com.mx';
                    await restaurant.update({
                        subdomain: cleanSubdomain,
                        subdomainUrl: `https://${cleanSubdomain}.${rootDomain}`
                    }, { transaction });
                }
            }

            const existingPortal = await PortalConfig.findOne({ where: { restaurantId: restaurant.id }, transaction });
            const portalUpdates = {
                portalName: (portalData.portalName && String(portalData.portalName).trim()) || existingPortal?.portalName || restaurant.name,
                primaryColor: portalData.primaryColor || existingPortal?.primaryColor || '#2563EB',
                secondaryColor: portalData.secondaryColor || existingPortal?.secondaryColor || '#1E40AF',
                welcomeMessage: portalData.welcomeMessage !== undefined ? portalData.welcomeMessage : existingPortal?.welcomeMessage,
                showWelcomeMessage: portalData.showWelcomeMessage !== undefined ? Boolean(portalData.showWelcomeMessage) : (existingPortal?.showWelcomeMessage ?? true),
            };

            if (req.files?.logo?.[0]) {
                const newLogoUrl = buildSecureFileUrl(req.files.logo[0].filename, true);
                portalUpdates.logoUrl = newLogoUrl;
                await restaurant.update({ logoUrl: newLogoUrl }, { transaction });
            } else if (portalData.logoUrl && !String(portalData.logoUrl).startsWith('blob:')) {
                portalUpdates.logoUrl = portalData.logoUrl;
            }

            if (req.files?.backgroundImage?.[0]) {
                portalUpdates.backgroundImage = buildSecureFileUrl(req.files.backgroundImage[0].filename, true);
            } else if (portalData.backgroundImage && !String(portalData.backgroundImage).startsWith('blob:')) {
                portalUpdates.backgroundImage = portalData.backgroundImage;
            }

            let savedPortal;
            if (existingPortal) {
                savedPortal = await existingPortal.update(portalUpdates, { transaction });
            } else {
                savedPortal = await PortalConfig.create({
                    ...portalUpdates,
                    restaurantId: restaurant.id
                }, { transaction });
            }

            await transaction.commit();
            res.status(200).json({
                success: true,
                message: 'Configuración del portal guardada exitosamente.',
                portalConfig: savedPortal,
                subdomain: restaurant.subdomain,
                subdomainUrl: restaurant.subdomainUrl
            });
        } catch (error) {
            await transaction.rollback();
            if (req.files) {
                Object.values(req.files).flat().forEach((file) => {
                    fsPromises.unlink(file.path).catch(() => {});
                });
            }
            console.error('[Restaurant-Service PUT /:restaurantId/portal] Error:', error);
            res.status(500).json({ success: false, message: error.message || 'Error al actualizar el portal.' });
        }
    }
);

// PUT /:id (Actualizar Restaurante)
restaurantRouter.put('/:id', 
    authenticateToken,
    secureUpload.fields([
        { name: 'logo', maxCount: 1 },
        { name: 'csdCertificate', maxCount: 1 },
        { name: 'csdKey', maxCount: 1 }
    ]),
    async (req, res) => {
        const { id } = req.params;
        const userId = req.user.id;
        const transaction = await sequelize.transaction();

        try {
            const restaurant = await Restaurant.findOne({ where: { id, userId }, transaction });
            if (!restaurant) {
                await transaction.rollback();
                return res.status(404).json({ success: false, message: 'Restaurante no encontrado o no autorizado.' });
            }

            let restaurantData = req.body.restaurantData || {};
            let fiscalData = req.body.fiscalData;
            
            if (typeof restaurantData === 'string') restaurantData = JSON.parse(restaurantData);
            if (typeof fiscalData === 'string') fiscalData = JSON.parse(fiscalData);

            const updates = normalizeRestaurantInput(restaurantData);
            if (updates.connectionPassword === '') delete updates.connectionPassword;
            
            if (req.files?.logo) {
                if (restaurant.logoUrl) {
                    const oldFilename = path.basename(restaurant.logoUrl);
                    fsPromises.unlink(path.join(__dirname, 'secure_uploads', 'public', oldFilename)).catch(() => {});
                }
                updates.logoUrl = buildSecureFileUrl(req.files.logo[0].filename, true);
            }

            if (restaurantData.name && restaurantData.name !== restaurant.name && !restaurant.subdomain) {
                try {
                    const newSubdomain = generateSubdomainName(restaurantData.name, id);
                    const subdomainCreated = await createCpanelSubdomain(newSubdomain);
                    if (subdomainCreated) {
                        const rootDomain = process.env.ROOT_DOMAIN || 'nextmanager.com.mx';
                        updates.subdomain = newSubdomain;
                        updates.subdomainUrl = `https://${newSubdomain}.${rootDomain}`;
                    }
                } catch (e) {}
            }

            await restaurant.update(updates, { transaction });
            
            if (fiscalData) {
                const fiscal = await FiscalData.findOne({ where: { restaurantId: id }, transaction });
                const fiscalUpdates = { ...fiscalData };
                if (fiscalUpdates.csdPassword === '') delete fiscalUpdates.csdPassword;
                
                if (req.files?.csdCertificate) {
                    if (fiscal?.csdCertificateUrl) {
                        const oldFilename = path.basename(fiscal.csdCertificateUrl);
                        fsPromises.unlink(path.join(__dirname, 'secure_uploads', 'private', oldFilename)).catch(() => {});
                    }
                    fiscalUpdates.csdCertificateUrl = buildSecureFileUrl(req.files.csdCertificate[0].filename, false, id);
                }
                
                if (req.files?.csdKey) {
                    if (fiscal?.csdKeyUrl) {
                        const oldFilename = path.basename(fiscal.csdKeyUrl);
                        fsPromises.unlink(path.join(__dirname, 'secure_uploads', 'private', oldFilename)).catch(() => {});
                    }
                    fiscalUpdates.csdKeyUrl = buildSecureFileUrl(req.files.csdKey[0].filename, false, id);
                }
                
                if (fiscal) {
                    await fiscal.update(fiscalUpdates, { transaction });
                } else {
                    await FiscalData.create({ ...fiscalUpdates, restaurantId: id }, { transaction });
                }
            }
            
            await transaction.commit();
            const updatedRestaurant = await Restaurant.findByPk(id, { 
                include: [{ model: FiscalData, attributes: { exclude: ['csdPassword'] } }]
            });
            res.status(200).json({ success: true, restaurant: updatedRestaurant });
        } catch (error) {
            await transaction.rollback();
            if (req.files) {
                Object.values(req.files).flat().forEach((file) => {
                    fsPromises.unlink(file.path).catch(() => {});
                });
            }
            res.status(500).json({ success: false, message: error.message || 'Error al actualizar el restaurante.' });
        }
    }
);

// DELETE /:id (Eliminar Restaurante)
restaurantRouter.delete('/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const userId = req.user.id;
    try {
        const restaurant = await Restaurant.findOne({ where: { id, userId } });
        if (!restaurant) return res.status(404).json({ success: false, message: 'Restaurante no encontrado o no autorizado.' });
        
        await deleteRestaurantFiles(id);
        await restaurant.destroy();
        res.status(200).json({ success: true, message: 'Restaurante deactivated exitosamente.' });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Error al desactivar el restaurante.' });
    }
});

// GET / (Listar todos los restaurantes de un usuario)
restaurantRouter.get('/', authenticateToken, async (req, res) => {
    const userId = req.user.id;
    try {
        const restaurants = await Restaurant.findAll({ 
            where: { userId },
            include: [{ model: FiscalData, attributes: { exclude: ['csdPassword'] } }]
        });
        res.status(200).json({ success: true, restaurants });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Error al obtener los restaurantes.' });
    }
});

// GET /subdomain/check
restaurantRouter.get('/subdomain/check', authenticateToken, async (req, res) => {
    const { name } = req.query;
    if (!name || name.trim().length < 3) {
        return res.status(400).json({ success: false, available: false, message: "Mínimo 3 caracteres." });
    }
    const subdomainRegex = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
    if (!subdomainRegex.test(name)) {
        return res.status(400).json({ success: false, available: false, message: "Formato inválido." });
    }
    try {
        const existing = await Restaurant.findOne({ where: { subdomain: name } });
        if (existing) {
            res.status(200).json({ success: true, available: false, message: "Subdominio ocupado." });
        } else {
            res.status(200).json({ success: true, available: true });
        }
    } catch (error) {
        res.status(500).json({ success: false, available: false, message: 'Error del servidor.' });
    }
});

// GET /public/data/:restaurantId (SOLO campos públicos, nunca exponer agentKey ni credenciales DB/VPN)
restaurantRouter.get('/public/data/:restaurantId', async (req, res) => {
    try {
        const { restaurantId } = req.params;
        const restaurant = await Restaurant.findByPk(restaurantId, {
            attributes: ['id', 'name', 'address', 'logoUrl', 'subdomain'],
            include: [{
                model: PortalConfig,
                attributes: ['portalName', 'logoUrl', 'primaryColor', 'secondaryColor', 'welcomeMessage', 'showWelcomeMessage', 'backgroundImage']
            }]
        });
        if (!restaurant) return res.status(404).json({ success: false, message: 'No encontrado.' });
        res.status(200).json({ success: true, restaurant });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Error al obtener datos.' });
    }
});

// POST /:restaurantId/generate-agent-key
restaurantRouter.post('/:restaurantId/generate-agent-key', authenticateToken, async (req, res) => {
    const { restaurantId } = req.params;
    const userId = req.user.id;
    try {
        const restaurant = await Restaurant.findOne({ where: { id: restaurantId, userId } });
        if (!restaurant) return res.status(404).json({ success: false, message: 'No autorizado.' });

        // La columna agentKey en Postgres es DataTypes.UUID
        const agentKey = uuidv4();
        restaurant.agentKey = agentKey;
        await restaurant.save();
        res.status(200).json({ success: true, agentKey, message: 'Clave generada exitosamente.' });
    } catch (error) {
        console.error('[Restaurant-Service /generate-agent-key] Error:', error);
        res.status(500).json({ success: false, message: 'Error interno.' });
    }
});

// POST /internal/validate-agent-key
restaurantRouter.post('/internal/validate-agent-key', async (req, res) => {
    const { agentKey } = req.body;
    if (!agentKey) return res.status(400).json({ success: false, message: 'Falta agentKey.' });
    try {
        const restaurant = await Restaurant.findOne({ where: { agentKey }, attributes: ['id', 'name'] });
        if (restaurant) {
            res.status(200).json({ success: true, restaurantId: restaurant.id });
        } else {
            res.status(404).json({ success: false, message: 'No encontrada.' });
        }
    } catch (error) {
        res.status(500).json({ success: false, message: 'Error interno.' });
    }
});

// GET /portal-branding/:subdomain
restaurantRouter.get('/portal-branding/:subdomain', async (req, res) => {
    try {
        const { subdomain } = req.params;
        const restaurant = await Restaurant.findOne({
            where: { subdomain: subdomain.toLowerCase().trim() },
            include: [{
                model: PortalConfig,
                attributes: ['portalName', 'logoUrl', 'primaryColor', 'secondaryColor', 'welcomeMessage', 'showWelcomeMessage', 'backgroundImage']
            }],
            attributes: ['id', 'name', 'logoUrl', 'subdomain']
        });

        if (!restaurant) {
            return res.status(404).json({ success: false, message: 'No encontrado.' });
        }

        const portal = restaurant.PortalConfig || {};
        const brandingData = {
            restaurantId: restaurant.id,
            name: portal.portalName || restaurant.name,
            logoUrl: portal.logoUrl || restaurant.logoUrl || null,
            primaryColor: portal.primaryColor || '#005DAB',
            secondaryColor: portal.secondaryColor || '#1E40AF',
            welcomeMessage: portal.welcomeMessage || null,
            showWelcomeMessage: portal.showWelcomeMessage !== false,
            backgroundImage: portal.backgroundImage || null,
        };
        res.status(200).json({ success: true, branding: brandingData });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Error al obtener branding.' });
    }
});

// POST /portal/:restaurantId/search-ticket
restaurantRouter.post('/portal/:restaurantId/search-ticket', async (req, res) => {
    const { restaurantId } = req.params;
    const rawTicket = req.body?.ticketNumber;
    if (rawTicket === undefined || rawTicket === null || String(rawTicket).trim() === '') {
        return res.status(400).json({ success: false, message: 'Ticket requerido.' });
    }
    const ticketNumber = String(rawTicket).trim();

    try {
        const restaurant = await Restaurant.findByPk(restaurantId);
        if (!restaurant) return res.status(404).json({ success: false, message: 'No configurado.' });
        
        const safeTicket = ticketNumber.replace(/'/g, "''");
        const query = `SELECT TOP 1 total, fecha FROM cheques WHERE numcheque = '${safeTicket}' AND pagado = 1`;
        let ticketData;

        if (restaurant.connectionMethod === 'agent') {
            const correlationId = uuidv4();
            const commandPromise = new Promise((resolve, reject) => {
                pendingRequests.set(correlationId, { resolve, reject });
                setTimeout(() => {
                    if (pendingRequests.has(correlationId)) {
                        pendingRequests.delete(correlationId);
                        reject(new Error('Timeout del agente.'));
                    }
                }, 30000);
            });

            await fetch(`http://connector-service:4006/internal/send-command`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ clientId: restaurantId, command: 'search_ticket', correlationId, data: { sql: query } })
            });

            const agentResponse = await commandPromise;
            ticketData = Array.isArray(agentResponse) ? agentResponse[0] : agentResponse;
        } else {
            return res.status(501).json({
                success: false,
                message: 'La búsqueda de tickets en el portal requiere el Agente NextFactura conectado en el punto de venta.'
            });
        }

        if (!ticketData) return res.status(404).json({ success: false, message: 'Ticket inválido o no pagado.' });

        res.status(200).json({
            success: true,
            ticket: { id: ticketNumber, amount: ticketData.total, date: ticketData.fecha }
        });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// POST /portal/:restaurantId/generate-invoice
restaurantRouter.post('/portal/:restaurantId/generate-invoice', async (req, res) => {
    const { restaurantId } = req.params;
    const { ticket, fiscalData: clientFiscalData } = req.body || {};
    if (!ticket || !ticket.id || !clientFiscalData) {
        return res.status(400).json({ success: false, message: 'Faltan datos del ticket o del receptor.' });
    }

    try {
        const restaurant = await Restaurant.findByPk(restaurantId, { include: [FiscalData] });
        const fiscalRecord = restaurant?.FiscalDatum || restaurant?.FiscalData;
        if (!restaurant || !fiscalRecord) {
            return res.status(404).json({ success: false, message: 'Datos fiscales del restaurante no encontrados.' });
        }

        const safeTicketId = String(ticket.id).trim().replace(/'/g, "''");
        const detailsQuery = `SELECT cd.cantidad, cd.precio, p.descripcion FROM cheqdet cd JOIN Productos p ON cd.idproducto = p.idproducto WHERE cd.movimiento = '${safeTicketId}'`;
        let ticketDetails;

        if (restaurant.connectionMethod === 'agent') {
            const correlationId = uuidv4();
            const commandPromise = new Promise((resolve, reject) => {
                pendingRequests.set(correlationId, { resolve, reject });
                setTimeout(() => {
                    if (pendingRequests.has(correlationId)) {
                        pendingRequests.delete(correlationId);
                        reject(new Error('Timeout del agente.'));
                    }
                }, 30000);
            });

            await fetch(`http://connector-service:4006/internal/send-command`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ clientId: restaurantId, command: 'get_ticket_details', correlationId, data: { sql: detailsQuery } })
            });
            ticketDetails = await commandPromise;
        } else {
            return res.status(501).json({
                success: false,
                message: 'La generación de facturas desde el portal requiere el Agente NextFactura conectado.'
            });
        }

        if (!ticketDetails || ticketDetails.length === 0) {
            return res.status(404).json({ success: false, message: 'No se encontraron conceptos para este ticket.' });
        }

        const certBase64 = await getFileAsBase64(fiscalRecord.csdCertificateUrl);
        const keyBase64 = await getFileAsBase64(fiscalRecord.csdKeyUrl);

        // Extraer código postal de la dirección fiscal del emisor si no viene explícito
        const extractedZip = (String(fiscalRecord.fiscalAddress || '').match(/\b\d{5}\b/) || [])[0] || '00000';
        const pacServiceUrl = process.env.PAC_SERVICE_URL || 'http://pac-service:3005';
        const pacResponse = await fetch(`${pacServiceUrl}/stamp`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY
            },
            body: JSON.stringify({
                ticket,
                ticketDetails,
                clientFiscalData,
                restaurantFiscalData: {
                    ...fiscalRecord.toJSON(),
                    zipCode: fiscalRecord.zipCode || extractedZip,
                    userId: restaurant.userId,
                    id: restaurant.id
                },
                csd: { certBase64, keyBase64, password: fiscalRecord.csdPassword }
            })
        });

        const invoiceResult = await pacResponse.json();
        if (!pacResponse.ok) throw new Error(invoiceResult.message || 'Error de timbrado.');

        const notificationServiceUrl = process.env.NOTIFICATION_SERVICE_URL || 'http://notification-service:4005';
        try {
            await fetch(`${notificationServiceUrl}/send-invoice`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY
                },
                body: JSON.stringify({
                    recipientEmail: clientFiscalData.email,
                    pdfBase64: invoiceResult.pdf,
                    xmlBase64: invoiceResult.xml,
                    clientName: clientFiscalData.razonSocial,
                    restaurantName: restaurant.name
                })
            });
        } catch (emailErr) {
            console.error('[Restaurant-Service /generate-invoice] Error enviando correo (factura ya timbrada):', emailErr.message);
        }
        
        res.status(200).json({
            success: true,
            message: 'Factura generada y enviada exitosamente.',
            invoiceId: invoiceResult.uuid,
            uuid: invoiceResult.uuid,
            pdfBase64: invoiceResult.pdf,
            xmlBase64: invoiceResult.xml
        });
    } catch (error) {
        console.error('[Restaurant-Service /generate-invoice] Error:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// GET /:id (Obtener un Restaurante específico)
restaurantRouter.get('/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const userId = req.user.id;
    try {
        const restaurant = await Restaurant.findOne({
            where: { id, userId },
            include: [{ model: FiscalData, attributes: { exclude: ['csdPassword'] } }]
        });
        if (!restaurant) return res.status(404).json({ success: false, message: 'No encontrado o no autorizado.' });
        res.status(200).json({ success: true, restaurant });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Error al obtener el restaurante.' });
    }
});

// =========================================================================
// --- FIN DE LAS RUTAS DEL ROUTER ---
// =========================================================================

// --- MIDDLEWARE DE ERROR GLOBAL ---
app.use((err, req, res, next) => {
    console.error('Error no manejado:', err);
    res.status(500).json({
        success: false,
        message: 'Error interno del servidor'
    });
});

// --- ARRANQUE DEL SERVIDOR ---
const PORT = process.env.RESTAURANT_SERVICE_PORT || 4002;

const startServer = async () => {
    try {
        await sequelize.authenticate();
        console.log(`[Restaurant-Service] Conexión con la base de datos establecida exitosamente.`);
        
        // Sincronización sin alter para evitar duplicar constraints infinitamente
        await sequelize.sync();
        console.log(`[Restaurant-Service] Tablas sincronizadas con la base de datos.`);
        
        app.listen(PORT, '0.0.0.0', () => { // ⚠️ ESCUCHAR EN TODAS LAS INTERFACES
            console.log(`🚀 Restaurant Service escuchando en el puerto ${PORT}`);
            logger.info(`🚀 Restaurant Service escuchando en el puerto ${PORT}`);
        });
    } catch (error) {
        logger.error('Error catastrófico al iniciar Restaurant Service', { 
            service: 'restaurant-service',
            error: error.message, 
            stack: error.stack 
        });
        process.exit(1);
    }
};

// Manejar señales de terminación
process.on('SIGTERM', async () => {
    console.log('SIGTERM recibido, cerrando servidor...');
    await sequelize.close();
    await redisClient.quit();
    process.exit(0);
});

process.on('SIGINT', async () => {
    console.log('SIGINT recibido, cerrando servidor...');
    await sequelize.close();
    await redisClient.quit();
    process.exit(0);
});

startServer();