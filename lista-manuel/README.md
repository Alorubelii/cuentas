# La lista de Manuel

Lista compartida de cosas para el bebé (PWA). Los dos veis los cambios en directo. No hace falta cuenta.

## Puesta en marcha
1. Crea un proyecto nuevo en Firebase (console.firebase.google.com).
2. Authentication > Método de inicio de sesión > activa **Anónimo**.
3. Firestore Database > Crear base de datos > pestaña **Reglas**: pega `firestore.rules` y publica.
4. Configuración del proyecto > Tus apps > Web: copia `firebaseConfig` y pégalo en `index.html` (donde pone `PEGAR_AQUI`).
5. Ábrela, pon tu nombre, **Crear nuestra lista** y envía el enlace por WhatsApp.

Usa un proyecto de Firebase propio para esta app: no reutilices el de Rellano, porque activar el acceso anónimo allí podría abrir sus datos.
