// services/auth-service/utils/pushNotifier.js

/**
 * Envía una notificación push real a través de los servidores de Expo
 * @param {string} pushToken - Token del dispositivo (ej: ExponentPushToken[xxxx])
 * @param {string} title - Título de la notificación
 * @param {string} body - Mensaje / descripción
 * @param {object} data - Metadatos adicionales para la app móvil
 */
async function sendPushNotification(pushToken, title, body, data = {}) {
    if (!pushToken || typeof pushToken !== 'string' || !pushToken.startsWith('ExponentPushToken')) {
        console.warn('[PushNotifier] Token inválido o ausente:', pushToken);
        return { success: false, reason: 'Token inválido o no configurado' };
    }

    const message = {
        to: pushToken,
        sound: 'default',
        title,
        body,
        data,
        priority: 'high',
        channelId: 'default'
    };

    try {
        const response = await fetch('https://exp.host/--/api/v2/push/send', {
            method: 'POST',
            headers: {
                Accept: 'application/json',
                'Accept-Encoding': 'gzip, deflate',
                'Content-Type': 'application/json',
            },
            body: JSON.stringify(message),
        });

        const result = await response.json();
        console.log('[PushNotifier] Respuesta de Expo:', JSON.stringify(result));
        return { success: true, result };
    } catch (error) {
        console.error('[PushNotifier] Error al contactar Expo Push Service:', error);
        return { success: false, error: error.message };
    }
}

module.exports = { sendPushNotification };