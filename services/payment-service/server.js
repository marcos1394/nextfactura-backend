// --- services/payment-service/server.js (Versión Profesional y Completa) ---

require('dotenv').config();
const logger = require('./logger'); // Importa tu nuevo logger

// --- Imports de Librerías ---
const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const { Sequelize, DataTypes, UUIDV4, Op } = require('sequelize');
const { MercadoPagoConfig, Preference, Payment } = require('mercadopago');
const jwt = require('jsonwebtoken');
const cron = require('node-cron');

const app = express();
// Usamos express.json() y express.urlencoded() ya que bodyParser está deprecado en Express > 4.16
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser()); // <-- Usa el middleware

// --- CONFIGURACIÓN DEL ROUTER PARA CONECTAR CON EL API GATEWAY ---
// Montaje dual: soporta tanto rutas con prefijo /api/payments (llamadas directas)
// como rutas en raíz / (cuando API Gateway elimina /api/payments)
const paymentRouter = express.Router();
app.use('/api/payments', paymentRouter);
app.use('/', paymentRouter);

// --- Inicialización de Servicios Externos ---
const mpClient = new MercadoPagoConfig({ accessToken: process.env.MP_ACCESS_TOKEN });
const payment = new Payment(mpClient);
const preference = new Preference(mpClient);
const resend = process.env.RESEND_API_KEY ? new (require('resend').Resend)(process.env.RESEND_API_KEY) : null;

// --- Nuevas Funciones Auxiliares ---

/**
 * Envía correos electrónicos usando Resend.
 * @param {string} to - Email del destinatario.
 * @param {string} subject - Asunto del correo.
 * @param {string} html - Contenido HTML del correo.
 */
async function sendEmail(to, subject, html) {
    if (!process.env.RESEND_API_KEY) {
        console.warn(`[Email] RESEND_API_KEY no configurada. Simulación de correo para ${to}:`);
        console.log(`Asunto: ${subject}`);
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

// --- Conexión a Base de Datos ---
const sequelize = new Sequelize(process.env.DATABASE_URL, {
    dialect: 'postgres',
    logging: false,
    // Elimina dialectOptions si no usas SSL
});

// --- Modelos de Datos ---

const User = sequelize.define('User', {
    id: { type: DataTypes.UUID, primaryKey: true },
}, { 
    tableName: 'users', 
    timestamps: false,
    sync: false // <--- ¡AÑADE ESTO! Le prohíbe a este servicio alterar la tabla 'users'
});

const Plan = sequelize.define('Plan', {
    id: { type: DataTypes.UUID, defaultValue: UUIDV4, primaryKey: true },
    name: { type: DataTypes.STRING, allowNull: false, unique: true },
    category: { type: DataTypes.STRING },
    timbres: { type: DataTypes.INTEGER, allowNull: false, defaultValue: 0 },
    
    // --- Campos de Precio Detallados ---
    price: { type: DataTypes.FLOAT, allowNull: false, defaultValue: 0 },
    price_monthly: { type: DataTypes.FLOAT, allowNull: false, defaultValue: 0 },
    price_annually: { type: DataTypes.FLOAT, allowNull: false, defaultValue: 0 },
    
    // --- Campos de UI ---
    tagline: { type: DataTypes.STRING }, // Ej. 'Recomendado', 'Esencial'
    description: { type: DataTypes.TEXT },
    features: { type: DataTypes.JSONB }, // Ej. [{ "text": "Facturación automática", "icon": "receipt" }]
    isHighlighted: { type: DataTypes.BOOLEAN, defaultValue: false },
    order: { type: DataTypes.INTEGER, defaultValue: 0 },
    
    // --- IDs de Mercado Pago por Ciclo ---
    mercadopagoId_monthly: { type: DataTypes.STRING },
    mercadopagoId_annually: { type: DataTypes.STRING },
    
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


// --- Definición de Relaciones ---
Plan.hasMany(PlanPurchase, { foreignKey: 'planId' });
PlanPurchase.belongsTo(Plan, { foreignKey: 'planId' });

// Una Compra de Plan pertenece a un Usuario
User.hasMany(PlanPurchase, { foreignKey: 'userId' });
PlanPurchase.belongsTo(User, { foreignKey: 'userId' });

// --- Middleware de Autenticación ---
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

// --- Middleware para proteger rutas de administración ---
const authenticateAdmin = (req, res, next) => {
    if (req.user && (req.user.role === 'Admin' || req.user.role === 'SuperAdmins')) {
        next();
    } else {
        res.status(403).json({ success: false, message: 'Acceso denegado. Se requiere rol de administrador.' });
    }
};

// --- Middleware para llamadas internas entre microservicios ---
const authenticateService = (req, res, next) => {
    const secretKey = req.headers['x-internal-secret'];
    if (!secretKey || secretKey !== process.env.INTERNAL_SECRET_KEY) {
        return res.status(403).json({ success: false, message: 'Acceso interno no autorizado.' });
    }
    next();
};

// Ruta base de estado para contenedores
app.get('/health', (req, res) => {
  res.status(200).json({ status: 'ok' });
});

// --- Rutas del Servicio de Pagos (Asignadas al paymentRouter) ---

// GET /subscription-check - Endpoint INTERNO para que otros servicios validen un plan.
paymentRouter.get('/subscription-check', authenticateToken, async (req, res) => {
    try {
        const activePurchase = await PlanPurchase.findOne({
            where: {
                userId: req.user.id,
                status: 'active',
                expirationDate: { [Op.gt]: new Date() } // Op.gt es "greater than"
            }
        });

        if (!activePurchase) {
            return res.status(403).json({ 
                success: false, 
                canCreate: false, 
                reason: 'No tienes una suscripción activa.' 
            });
        }

        res.status(200).json({ success: true, canCreate: true });

    } catch (error) {
        console.error('[Payment-Service /subscription-check] Error:', error);
        res.status(500).json({ success: false, canCreate: false, reason: 'Error interno al verificar la suscripción.' });
    }
});

// GET /plans - Endpoint público para listar los planes disponibles
paymentRouter.get('/plans', async (req, res) => {
    try {
        const plans = await Plan.findAll({ 
            where: { isActive: true },
            order: [['order', 'ASC'], ['price_monthly', 'ASC']]
        });
        res.status(200).json({ success: true, plans });
    } catch (error) {
        console.error('[Payment-Service /plans] Error:', error);
        res.status(500).json({ success: false, message: 'Error al obtener los planes.' });
    }
});

// POST /create-preference - Ruta protegida para crear una preferencia de pago
paymentRouter.post('/create-preference', authenticateToken, async (req, res) => {
    const { planId, billingCycle, origin } = req.body;
    // Siempre usar el usuario autenticado del JWT para prevenir IDOR
    const userId = req.user.id;
    const payerInfo = req.body.payerInfo || {
        email: req.user?.email || 'cliente@nextmanager.com.mx',
        name: req.user?.name || 'Cliente',
        surname: ''
    };
    const logPrefix = '[Payment-Service /create-preference]';

    if (!planId || !billingCycle || !userId) {
        return res.status(400).json({ success: false, message: 'Faltan datos requeridos (planId, billingCycle).' });
    }

    try {
        const plan = await Plan.findByPk(planId);
        if (!plan) {
            logger.warn(`${logPrefix} Plan no encontrado: ${planId}`);
            return res.status(404).json({ success: false, message: 'Plan no encontrado.' });
        }

        const price = billingCycle === 'annually' ? plan.price_annually : plan.price_monthly;
        const planTitle = `Plan ${plan.name} (${billingCycle === 'annually' ? 'Anual' : 'Mensual'})`;

        const purchase = await PlanPurchase.create({
            userId,
            planId,
            price: price,
            status: 'pending_payment',
            origin: origin || 'unknown',
            planName: plan.name,
            period: billingCycle
        });

        // --- LÓGICA DE URLs DE RETORNO DINÁMICAS ---
        const webBackUrls = {
            success: `${process.env.CLIENT_URL_PROD}/payment-success`,
            failure: `${process.env.CLIENT_URL_PROD}/payment-failure`,
            pending: `${process.env.CLIENT_URL_PROD}/payment-pending`
        };
        
        const mobileBackUrls = {
            success: 'nextmanager://payment/success',
            failure: 'nextmanager://payment/failure',
            pending: 'nextmanager://payment/pending'
        };

        const back_urls = (origin === 'mobile_app_onboarding') ? mobileBackUrls : webBackUrls;

        const preferenceData = {
            items: [{
                id: plan.id,
                title: planTitle,
                quantity: 1,
                unit_price: price,
                currency_id: 'MXN'
            }],
            payer: {
                email: payerInfo.email,
                name: payerInfo.name,
                surname: payerInfo.surname
            },
            back_urls: back_urls,
            auto_return: 'approved',
            notification_url: `${process.env.CLIENT_URL_PROD}/api/payments/webhook/mercadopago`,
            external_reference: purchase.id.toString(),
        };

        const result = await preference.create({ body: preferenceData });
        
        purchase.preferenceId = result.id;
        await purchase.save();

        logger.info(`${logPrefix} Preferencia ${result.id} creada para compra ${purchase.id}. Origen: ${origin}`);
        res.status(201).json({ 
            success: true, 
            init_point: result.init_point, 
            preferenceId: result.id,
            external_reference: purchase.id.toString()
        });

    } catch (error) {
        logger.error(`${logPrefix} Error:`, error);
        res.status(500).json({ success: false, message: 'Error al crear la preferencia de pago.' });
    }
});

// GET /purchase-status/:purchaseId - Obtener estado exacto de una compra
paymentRouter.get('/purchase-status/:purchaseId', authenticateToken, async (req, res) => {
    const { purchaseId } = req.params;
    const userId = req.user.id;
    const logPrefix = `[Payment /purchase-status]`;

    logger.info(`${logPrefix} Solicitud para verificar estado de compra ${purchaseId} por usuario ${userId}`);

    try {
        const purchase = await PlanPurchase.findOne({
            where: {
                id: purchaseId,
                userId: userId 
            }
        });

        if (!purchase) {
            logger.warn(`${logPrefix} Compra ${purchaseId} no encontrada o no pertenece al usuario ${userId}.`);
            return res.status(404).json({ success: false, message: 'Registro de compra no encontrado.' });
        }

        logger.info(`${logPrefix} Compra ${purchaseId} encontrada. Estado actual: ${purchase.status}.`);
        res.status(200).json({
            success: true,
            status: purchase.status
        });

    } catch (error) {
        logger.error(`${logPrefix} Error al consultar la compra ${purchaseId}:`, { 
            error: error.message, 
            stack: error.stack 
        });
        res.status(500).json({ success: false, message: 'Error interno al verificar el estado de la compra.' });
    }
});

// POST /webhook/mercadopago - Webhook oficial para escuchar notificaciones de IPN
paymentRouter.post('/webhook/mercadopago', async (req, res) => {
    const { type, data } = req.body;

    if (type === 'payment') {
        try {
            const paymentDetails = await payment.get({ id: data.id });
            const purchaseId = parseInt(paymentDetails.external_reference, 10);
            
            const purchase = await PlanPurchase.findByPk(purchaseId);
            if (!purchase) {
                console.warn(`[Webhook] Compra con ID ${purchaseId} no encontrada.`);
                return res.sendStatus(200);
            }

            if (paymentDetails.status === 'approved' && purchase.status !== 'active') {
                const planDetails = await Plan.findByPk(purchase.planId);
                if (!planDetails) {
                    console.error(`[Webhook] No se encontró el plan con ID ${purchase.planId} para la compra ${purchase.id}.`);
                    return res.sendStatus(500);
                }
                
                const timbresToAllocate = planDetails.timbres;
                console.log(`[Webhook] Plan "${planDetails.name}" activado. Asignando ${timbresToAllocate} timbres.`);

                purchase.status = 'active';
                purchase.paymentId = paymentDetails.id.toString();
                purchase.purchaseDate = new Date();
                purchase.timbres_allocated = timbresToAllocate; 
                
                const expiration = new Date();
                if (purchase.period === 'monthly') {
                    expiration.setMonth(expiration.getMonth() + 1);
                } else {
                    expiration.setFullYear(expiration.getFullYear() + 1);
                }
                purchase.expirationDate = expiration;
                
                await purchase.save();
                
                console.log(`[Webhook] Compra ${purchase.id} para usuario ${purchase.userId} activada exitosamente.`);

                const userEmail = paymentDetails.payer?.email;
                if (userEmail) {
                    const emailHtml = `<h1>¡Gracias por tu compra!</h1>
                                       <p>Tu plan <strong>${planDetails.name}</strong> ha sido activado.</p>
                                       <p>Se han añadido <strong>${timbresToAllocate} timbres</strong> a tu cuenta.</p>
                                       <p>Estará vigente hasta el: ${purchase.expirationDate.toLocaleDateString('es-MX')}.</p>`;
                    sendEmail(userEmail, 'Confirmación de tu plan en NextManager', emailHtml);
                }
            } else if (paymentDetails.status === 'rejected' && purchase.status === 'pending_payment') {
                purchase.status = 'rejected';
                purchase.paymentId = paymentDetails.id.toString();
                await purchase.save();
                console.log(`[Webhook] Compra ${purchase.id} marcada como rechazada.`);
            } else {
                console.log(`[Webhook] Estado de pago no relevante (${paymentDetails.status}) para la compra ${purchase.id}.`);
            }
        } catch (error) {
            console.error('[Webhook] Error procesando notificación:', error);
            return res.sendStatus(500);
        }
    }
    res.sendStatus(200);
});

// POST /internal/use-stamp - Descontar timbres fiscalizables
paymentRouter.post('/internal/use-stamp', authenticateService, async (req, res) => {
    const { userId } = req.body;

    if (!userId) {
        return res.status(400).json({ success: false, message: 'userId es requerido.' });
    }

    const transaction = await sequelize.transaction();
    try {
        const purchase = await PlanPurchase.findOne({
            where: { userId, status: 'active' },
            transaction
        });

        if (!purchase || purchase.timbres_used >= purchase.timbres_allocated) {
            await transaction.rollback();
            return res.status(402).json({ success: false, message: 'No tienes timbres disponibles.' });
        }

        purchase.timbres_used += 1;
        await purchase.save({ transaction });
        await transaction.commit();
        
        res.status(200).json({ success: true, remaining: purchase.timbres_allocated - purchase.timbres_used });

    } catch (error) {
        await transaction.rollback();
        console.error('[Payment-Service /internal/use-stamp] Error:', error);
        res.status(500).json({ success: false, message: 'Error al procesar el timbre.' });
    }
});

// POST /internal/refund-stamp - Reembolsar timbre si el PAC falla
paymentRouter.post('/internal/refund-stamp', authenticateService, async (req, res) => {
    const { userId } = req.body;

    if (!userId) {
        return res.status(400).json({ success: false, message: 'userId es requerido.' });
    }

    const transaction = await sequelize.transaction();
    try {
        const purchase = await PlanPurchase.findOne({
            where: { userId, status: 'active' },
            transaction
        });

        if (purchase && purchase.timbres_used > 0) {
            purchase.timbres_used -= 1;
            await purchase.save({ transaction });
        }
        await transaction.commit();
        res.status(200).json({ success: true, remaining: purchase ? purchase.timbres_allocated - purchase.timbres_used : 0 });
    } catch (error) {
        await transaction.rollback();
        console.error('[Payment-Service /internal/refund-stamp] Error:', error);
        res.status(500).json({ success: false, message: 'Error al reembolsar el timbre.' });
    }
});

// GET /status - Ver estado del plan actual logueado
paymentRouter.get('/status', authenticateToken, async (req, res) => {
    try {
        const activePurchase = await PlanPurchase.findOne({
            where: {
                userId: req.user.id,
                status: 'active',
                expirationDate: { [Op.gt]: new Date() }
            },
            include: Plan,
            order: [['purchaseDate', 'DESC']]
        });

        if (!activePurchase) {
            return res.status(200).json({ success: true, hasActivePlan: false, plan: null });
        }
        res.status(200).json({ success: true, hasActivePlan: true, purchase: activePurchase });
    } catch (error) {
        console.error('[Payment-Service /status] Error:', error);
        res.status(500).json({ success: false, message: 'Error al obtener el estado del plan.' });
    }
});

// GET /history - Historial de compras por usuario
paymentRouter.get('/history', authenticateToken, async (req, res) => {
    try {
        const purchases = await PlanPurchase.findAll({
            where: { userId: req.user.id },
            include: {
                model: Plan,
                attributes: ['name', 'features']
            },
            order: [['purchaseDate', 'DESC']]
        });
        res.status(200).json({ success: true, history: purchases });
    } catch (error) {
        console.error('[Payment-Service /history] Error:', error);
        res.status(500).json({ success: false, message: 'Error al obtener el historial de compras.' });
    }
});

// --- Rutas de Administración ---

// POST /admin/plans - Crea un nuevo plan
paymentRouter.post('/admin/plans', authenticateToken, authenticateAdmin, async (req, res) => {
    const { name, price, features, isActive } = req.body;
    try {
        const newPlan = await Plan.create({ name, price, features, isActive });
        res.status(201).json({ success: true, plan: newPlan });
    } catch (error) {
        console.error('[Payment-Service /admin/plans] Error:', error);
        res.status(500).json({ success: false, message: 'Error al crear el plan.' });
    }
});

// PUT /admin/plans/:id - Actualizar plan existente
paymentRouter.put('/admin/plans/:id', authenticateToken, authenticateAdmin, async (req, res) => {
    const { id } = req.params;
    const { name, price, features, isActive } = req.body;
    try {
        const plan = await Plan.findByPk(id);
        if (!plan) return res.status(404).json({ success: false, message: 'Plan no encontrado.' });

        plan.name = name ?? plan.name;
        plan.price = price ?? plan.price;
        plan.features = features ?? plan.features;
        plan.isActive = isActive ?? plan.isActive;
        
        await plan.save();
        res.status(200).json({ success: true, plan });
    } catch (error) {
        console.error('[Payment-Service /admin/plans/:id] Error:', error);
        res.status(500).json({ success: false, message: 'Error al actualizar el plan.' });
    }
});

// GET /admin/purchases - Listar compras de un usuario por ID
paymentRouter.get('/admin/purchases', authenticateToken, authenticateAdmin, async (req, res) => {
    const { userId } = req.query;
    if (!userId) return res.status(400).json({ success: false, message: 'Se requiere el parámetro "userId".' });

    try {
        const purchases = await PlanPurchase.findAll({ where: { userId } });
        res.status(200).json({ success: true, purchases });
    } catch (error) {
        console.error('[Payment-Service /admin/purchases] Error:', error);
        res.status(500).json({ success: false, message: 'Error al buscar las compras.' });
    }
});

// --- Arranque del Servidor (Versión Robusta) ---
const PORT = process.env.PAYMENT_SERVICE_PORT || 4003;

const startServer = async () => {
    try {
        // 1. Solo verifica que la conexión a la base de datos funciona.
        await sequelize.authenticate();
        console.log(`[Service] Conexión con la base de datos establecida exitosamente.`);

        // 2. Inicia el servidor Express para escuchar peticiones.
        app.listen(PORT, () => {
            logger.info(`🚀 Service escuchando en el puerto ${PORT}`);
        });
    } catch (error) {
        logger.error('Error catastrófico al iniciar', { 
            service: 'payment-service', 
            error: error.message, 
            stack: error.stack 
        });
    }
};

startServer();