// --- SERVER.JS CORREGIDO PARA MICROSERVICIO RESTAURANT ---

const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken'); // ⚠️ FALTABA ESTE IMPORT
const fs = require('fs'); // <--- CAMBIO CLAVE: Quita el .promises de aquí
const path = require('path'); // ⚠️ FALTABA ESTE IMPORT
require('dotenv').config();
const { v4: uuidv4 } = require('uuid'); // <-- AÑADE ESTA LÍNEA
const pendingRequests = new Map(); // <-- AÑADE ESTA LÍNEA
const cookieParser = require('cookie-parser'); // <-- AÑADE ESTA IMPORTACIÓN
const semver = require('semver'); // La librería que acabamos de instalar
const crypto = require('crypto'); // <-- AÑADE ESTA LÍNEA

// Importar el módulo de archivos seguros
const { 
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
    }
}, {
    tableName: 'portal_configs',
    timestamps: true
});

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
        const allFiles = await fs.readdir(publicDir);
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
            include: [{
                model: FiscalData,
                attributes: { exclude: ['csdPassword'] }
            }],
            order: [['createdAt', 'ASC']]
        });

        if (!restaurants || restaurants.length === 0) {
            return res.json({ success: true, restaurants: [] });
        }

        const formattedData = restaurants.map(r => {
            const fiscal = r.FiscalData || {};
            return {
                id: r.id,
                name: r.name,
                address: r.address,
                connectionMethod: r.connectionMethod,
                agentKey: r.agentKey,
                dbHost: r.dbHost,
                dbPort: r.dbPort,
                dbName: r.dbName,
                dbUser: r.dbUser,
                dbPassword: '',
                rfc: fiscal.rfc,
                businessName: fiscal.businessName,
                fiscalRegime: fiscal.fiscalRegime,
                fiscalAddress: fiscal.fiscalAddress,
                csdPassword: '',
                csdCertificateUrl: fiscal.csdCertificateUrl,
                csdKeyUrl: fiscal.csdKeyUrl
            };
        });
        res.json({ success: true, restaurants: formattedData });
    } catch (error) {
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

            parsedRestaurantData = cleanData(parsedRestaurantData);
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
                Object.values(req.files).flat().forEach(async (file) => {
                    try { await fs.unlink(file.path); } catch (e) {}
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

            let restaurantData = req.body.restaurantData;
            let fiscalData = req.body.fiscalData;
            
            if (typeof restaurantData === 'string') restaurantData = JSON.parse(restaurantData);
            if (typeof fiscalData === 'string') fiscalData = JSON.parse(fiscalData);

            const updates = { ...restaurantData };
            
            if (req.files?.logo) {
                if (restaurant.logoUrl) {
                    const oldFilename = path.basename(restaurant.logoUrl);
                    fs.unlink(path.join(__dirname, 'secure_uploads', 'public', oldFilename)).catch(() => {});
                }
                updates.logoUrl = buildSecureFileUrl(req.files.logo[0].filename, true);
            }

            if (restaurantData.name && restaurantData.name !== restaurant.name && !restaurant.subdomain) {
                try {
                    const newSubdomain = generateSubdomainName(restaurantData.name, id);
                    const subdomainCreated = await createCpanelSubdomain(newSubdomain);
                    if (subdomainCreated) {
                        const rootDomain = process.env.ROOT_DOMAIN || 'nextfactura.com.mx';
                        updates.subdomain = newSubdomain;
                        updates.subdomainUrl = `https://${newSubdomain}.${rootDomain}`;
                    }
                } catch (e) {}
            }

            await restaurant.update(updates, { transaction });
            
            if (fiscalData) {
                const fiscal = await FiscalData.findOne({ where: { restaurantId: id }, transaction });
                const fiscalUpdates = { ...fiscalData };
                
                if (req.files?.csdCertificate) {
                    if (fiscal?.csdCertificateUrl) {
                        const oldFilename = path.basename(fiscal.csdCertificateUrl);
                        fs.unlink(path.join(__dirname, 'secure_uploads', 'private', oldFilename)).catch(() => {});
                    }
                    fiscalUpdates.csdCertificateUrl = buildSecureFileUrl(req.files.csdCertificate[0].filename, false, id);
                }
                
                if (req.files?.csdKey) {
                    if (fiscal?.csdKeyUrl) {
                        const oldFilename = path.basename(fiscal.csdKeyUrl);
                        fs.unlink(path.join(__dirname, 'secure_uploads', 'private', oldFilename)).catch(() => {});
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
                Object.values(req.files).flat().forEach(async (file) => {
                    try { await fs.unlink(file.path); } catch (e) {}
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

// GET /public/data/:restaurantId
restaurantRouter.get('/public/data/:restaurantId', async (req, res) => {
    try {
        const { restaurantId } = req.params;
        const restaurant = await Restaurant.findByPk(restaurantId, {
            include: [{ model: PortalConfig, attributes: ['portalName', 'logoUrl', 'primaryColor'] }]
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

        const agentKey = crypto.randomBytes(32).toString('hex');
        restaurant.agentKey = agentKey;
        await restaurant.save();
        res.status(200).json({ success: true, agentKey, message: 'Clave generada exitosamente.' });
    } catch (error) {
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
            where: { subdomain },
            include: [{ model: PortalConfig, attributes: ['portalName', 'logoUrl', 'primaryColor'] }],
            attributes: ['id'] 
        });

        if (!restaurant || !restaurant.PortalConfig) {
            return res.status(404).json({ success: false, message: 'No encontrado.' });
        }

        const brandingData = {
            restaurantId: restaurant.id,
            name: restaurant.PortalConfig.portalName, 
            logoUrl: restaurant.PortalConfig.logoUrl, 
            primaryColor: restaurant.PortalConfig.primaryColor || '#005DAB'
        };
        res.status(200).json({ success: true, branding: brandingData });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Error al obtener branding.' });
    }
});

// POST /portal/:restaurantId/search-ticket
restaurantRouter.post('/portal/:restaurantId/search-ticket', async (req, res) => {
    const { restaurantId } = req.params;
    const { ticketNumber } = req.body;
    if (!ticketNumber) return res.status(400).json({ success: false, message: 'Ticket requerido.' });

    try {
        const restaurant = await Restaurant.findByPk(restaurantId);
        if (!restaurant) return res.status(404).json({ success: false, message: 'No configurado.' });
        
        const query = `SELECT TOP 1 total, fecha FROM cheques WHERE numcheque = '${ticketNumber.replace(/'/g, "''")}' AND pagado = 1`;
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
            ticketData = agentResponse[0];
        } else {
            const pool = await getConnectedPool({
                user: restaurant.connectionUser, 
                password: restaurant.connectionPassword,
                server: restaurant.connectionHost, 
                database: restaurant.connectionDbName,
                port: restaurant.connectionPort,
            });
            const result = await pool.request().query(query);
            ticketData = result.recordset[0];
            await pool.close();
        }

        if (!ticketData) return res.status(404).json({ success: false, message: 'Ticket inválido.' });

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
    const { ticket, fiscalData: clientFiscalData } = req.body;
    if (!ticket || !clientFiscalData) return res.status(400).json({ success: false, message: 'Faltan datos.' });

    try {
        const restaurant = await Restaurant.findByPk(restaurantId, { include: [FiscalData] });
        if (!restaurant || !restaurant.FiscalDatum) return res.status(404).json({ success: false, message: 'Datos fiscales no encontrados.' });

        const detailsQuery = `SELECT cd.cantidad, cd.precio, p.descripcion FROM cheqdet cd JOIN Productos p ON cd.idproducto = p.idproducto WHERE cd.movimiento = '${ticket.id.replace(/'/g, "''")}'`;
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
            const pool = await getConnectedPool({
                user: restaurant.connectionUser, password: restaurant.connectionPassword,
                server: restaurant.connectionHost, database: restaurant.connectionDbName, port: restaurant.connectionPort,
            });
            const result = await pool.request().query(detailsQuery);
            ticketDetails = result.recordset;
            await pool.close();
        }

        if (!ticketDetails || ticketDetails.length === 0) return res.status(404).json({ success: false, message: 'Sin productos.' });

        const certBase64 = await getFileAsBase64(restaurant.FiscalDatum.csdCertificateUrl);
        const keyBase64 = await getFileAsBase64(restaurant.FiscalDatum.csdKeyUrl);
        
        const pacServiceUrl = process.env.PAC_SERVICE_URL || 'http://pac-service:4005';
        const pacResponse = await fetch(`${pacServiceUrl}/stamp`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Internal-Secret': process.env.INTERNAL_SECRET_KEY },
            body: JSON.stringify({
                ticket, ticketDetails, clientFiscalData,
                restaurantFiscalData: { ...restaurant.FiscalDatum.toJSON(), userId: restaurant.userId, id: restaurant.id },
                csd: { certBase64, keyBase64, password: restaurant.FiscalDatum.csdPassword }
            })
        });

        const invoiceResult = await pacResponse.json();
        if (!pacResponse.ok) throw new Error(invoiceResult.message || 'Error de timbrado.');

        const notificationServiceUrl = process.env.NOTIFICATION_SERVICE_URL || 'http://notification-service:4007';
        await fetch(`${notificationServiceUrl}/send-invoice`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                recipientEmail: clientFiscalData.email, pdfBase64: invoiceResult.pdf, xmlBase64: invoiceResult.xml,
                clientName: clientFiscalData.razonSocial, restaurantName: restaurant.name
            })
        });
        
        res.status(200).json({ success: true, message: `Generada y enviada.`, invoiceId: invoiceResult.uuid });
    } catch (error) {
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