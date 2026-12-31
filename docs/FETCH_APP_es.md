# Obtener app y Analizar app

*Herramientas > Obtener app…* descarga una app de Android desde **F-Droid** o desde los
**releases de un proyecto de GitHub o GitLab**, la comprueba y la guarda en una carpeta.
*Analizar app (APK / IPA)…*, en el menú contextual de un `.apk` o `.ipa` del disco local,
muestra lo que contiene. Ninguna de las dos necesita una cuenta. Google Play y la App
Store son otras fuentes que necesitan una cuenta suya; están desactivadas por defecto
(véanse los últimos capítulos).

English: [FETCH_APP.md](FETCH_APP.md)

## Obtener app…

1. Elija la **fuente**.
   - *F-Droid*: escriba el nombre de la app o del paquete (`org.fdroid.fdroid`) y pulse
     *Buscar*; elija la app y la versión. El repositorio oficial viene incluido;
     *Añadir repositorio…* añade otro: hacen falta una dirección `https://` y la huella
     SHA-256 del certificado con que firma, y solo se acepta un índice firmado con ese
     certificado exacto.
   - *Releases de GitHub / GitLab*: escriba la dirección del proyecto
     (`https://github.com/propietario/repo`, `https://gitlab.com/grupo/proyecto`) y pulse
     *Listar releases*; se listan todos los APK de los últimos releases (sin los de
     depuración ni los sin firmar; la mejor coincidencia con su ABI va primero).
2. Elija la **carpeta de destino** y pulse *Descargar*. *Analizar la app tras la descarga*
   escribe `analysis.json` y `analysis.md` junto a la app y muestra el informe.
3. La ventana sigue utilizable todo el tiempo; *Cancelar* detiene el trabajo al instante.

### Qué se comprueba

- **F-Droid**: la firma JAR de `entry.jar` frente a la huella fijada; índice no más
  antiguo que su `maxAge` ni que el último visto (retroceso); el índice (o un diff) frente
  al SHA-256 y el tamaño de `entry.json`; el APK frente al SHA-256 y el tamaño del índice;
  después la propia firma del APK (v1, v2, v3), cuyo certificado debe nombrar el índice.
- **GitHub / GitLab**: solo https y los hosts del proyecto; SHA-256 del `digest` del asset o
  de un archivo de sumas del release (si no hay, `info.json` lo dice); firma v1/v2/v3; el
  firmante se recuerda la primera vez: otro certificado en un release posterior se rechaza
  hasta que acepte el cambio.

Un archivo que no pasa un paso se borra, nunca se conserva.

### Resultado

`<destino>/<fuente>/PKG-VERSION/` con `base.apk`, `info.json` (fuente, URL, hashes, huellas
de los certificados, esquemas de firma, versión, ABI, qué se verificó, hora) y, si se pide,
`analysis.json` / `analysis.md`. Los nombres los genera axross; una carpeta existente
nunca se sobrescribe.

## Analizar app

El archivo lo lee **nuestro propio analizador en un proceso aparte** con límites de
memoria, CPU y tiempo; Cancelar (o cerrar la ventana) lo mata, y una bomba zip, una
estructura dañada o un recuento absurdo terminan con una frase. Nada se ejecuta ni se instala.

**APK**: paquete, versiones, niveles de SDK; indicadores de depuración, copia de seguridad
y tráfico en claro; configuración de seguridad de red; permisos; actividades, servicios,
receptores y proveedores con su estado `exported` y filtros de intents; enlaces profundos;
esquemas de firma y certificado del firmante; bibliotecas nativas; clases DEX, URL, hosts,
direcciones IP y cadenas que parecen secretos (enmascaradas); rastreadores conocidos.

**IPA**: Info.plist, cada Mach-O (arquitecturas, `cryptid`, bibliotecas, firma de código:
identificador, team id, hash del CodeDirectory, entitlements, certificados), frameworks y
extensiones, manifiestos de privacidad, el perfil de aprovisionamiento incluido. El
ejecutable de la App Store está cifrado con FairPlay: **no se descifra** y su código no se
analiza; el informe lo dice.

La lista de rastreadores es una lista pequeña propia; un acierto significa que el SDK está
presente, no que esté activo. *Exportar JSON…* y *Exportar Markdown…* guardan el informe.

## En la línea de órdenes

```
axross --analyse-app app.apk [--app-format json|markdown]
axross --fetch-search "Fennec"
axross --fetch-list fdroid:org.fdroid.fdroid
axross --fetch-app fdroid:org.fdroid.fdroid[@CODIGO] [--fetch-abi arm64-v8a] [--fetch-output CARPETA] [--fetch-analyse]
axross --fetch-app github:propietario/repo[@TAG]
```

Código de salida 0 si todo va bien, 1 si falló una comprobación o la red (la frase sale
por stderr), 2 si el uso es incorrecto.

## Seguridad

El modo de seguridad «paranoid» bloquea la descarga (red); analizar un archivo local
sigue funcionando. Los ajustes (`~/.config/axross/fetch_app.json`, modo 0600) guardan la
carpeta de destino, sus repositorios y los firmantes recordados: ningún token ni contraseña.

## Google Play y App Store (cuentas, desactivadas por defecto)

Otras dos fuentes necesitan una cuenta suya y están **desactivadas hasta que las active**.
Ambas incumplen las condiciones de uso de la tienda (texto abajo); ambas usan un programa que
axross no incluye y que solo descarga cuando usted dice que sí. Solo se obtienen **apps
gratuitas o que la cuenta ya posee**; no se compra nada (única excepción: la licencia gratuita
de una app gratuita del App Store, tras una pregunta por esa misma app) y no se quita ninguna
protección contra copia.

> Descargar apps de este modo incumple las condiciones de uso de Google Play / del Apple App
> Store. Google y Apple pueden suspender o bloquear la cuenta que use, con todo lo comprado o
> guardado en ella (correo, fotos, compras). Use una cuenta aparte creada solo para esto, sin
> medio de pago ni datos importantes, nunca su cuenta principal. axross nunca guarda su
> contraseña; guarda un token de Google en el llavero del sistema (Apple: nada, solo durante
> esta sesión). Solo se descargan apps gratuitas o que la cuenta ya posee, y axross nunca
> quita la protección contra copia. Usted es responsable de lo que descarga y de cómo lo usa.

El texto, con la casilla *Entiendo y uso una cuenta aparte*, se muestra la primera vez que usa
una tienda y de nuevo cuando cambia la versión del programa; una línea de recordatorio queda
sobre los controles.

### Los programas (cadena de suministro)

| Tienda | Programa | Versión | Licencia | Plataformas |
|---|---|---|---|---|
| Google Play | [apkeep](https://github.com/EFForg/apkeep) | 1.1.0 | MIT | Linux x86_64 / aarch64 (glibc 2.38+), Windows x86_64 (sin compilación para macOS) |
| App Store | [ipatool](https://github.com/majd/ipatool) | 2.8.1 | MIT | Linux, macOS (no Windows) |

*Instalar programa…* descarga, tras su confirmación (se muestran nombre, versión, licencia,
tamaño, URL y SHA-256), el único archivo fijado del release oficial en GitHub, comprueba su
SHA-256 con el valor fijado en axross (`core/fetch_app/tool_pins.py`) y lo guarda en
`~/.local/share/axross/tools/` (0700). Se vuelve a comprobar antes de cada ejecución; un
archivo modificado nunca se ejecuta. No hay actualización automática: una versión nueva es una
entrada nueva que pasa la puerta de la cadena de suministro (antigüedad mínima de 14 días,
release existente, digests de GitHub iguales a lo fijado -
`python3 -I security/supply_chain_tools.py check`). ipatool 2.8.3 es hoy demasiado reciente;
por eso 2.8.1.

Los programas se ejecutan con lista de argumentos (sin shell), entorno mínimo (HOME propio,
nada de su entorno salvo proxy y certificados), grupo de procesos propio y límite de tiempo;
Cancelar termina todo el grupo.

### Google Play

1. Elija *Google Play*, *Activar…*, lea el texto, marque la casilla.
2. *Iniciar sesión…*: en un navegador normal, con la cuenta **aparte**, abra
   `https://accounts.google.com/EmbeddedSetup` (acepte las condiciones si aparecen), abra las
   herramientas de desarrollo, pestaña *Red*, elija la última petición a `accounts.google.com`,
   pestaña *Cookies* y copie el valor de la cookie **`oauth_token`** (empieza por `oauth2_4/`).
   Péguelo con la dirección de la cuenta. axross se lo entrega una vez a apkeep para obtener el
   **token AAS** duradero (`aas_et/...`) y guarda solo ese token (y la dirección que apkeep
   necesita) en el **llavero del sistema**. La cookie sirve una sola vez y poco tiempo. Si ya
   tiene un token AAS puede pegarlo en su lugar. Nunca se pide la contraseña, y se rechaza un
   token de «dispensador» (`ya29...`). Sin llavero utilizable el token queda en memoria hasta
   que termine axross y la ventana lo dice. *Cerrar sesión* lo borra.
3. Escriba el nombre del paquete (`com.example.app`), *Usar paquete* y *Descargar*. Google Play
   solo ofrece la última versión.

El camino del token: apkeep lee la dirección y el token AAS de la **entrada estándar** cuando no
están en la línea de órdenes; en cada descarga pasan por esa tubería - nunca en la línea de
órdenes (visible a otros procesos), nunca en el entorno, nunca en un archivo (no se usa
`apkeep.ini`: HOME es una carpeta privada vacía). La excepción es el canje único de la cookie:
apkeep 1.1.0 toma `--oauth-token` solo en la línea de órdenes (sin variable de entorno ni ini):
axross instala y verifica el programa *antes* de pedir la cookie, la canjea enseguida, termina el
proceso al imprimirse el token AAS y le da 30 s como máximo. **Riesgo residual**: en ese tiempo
otros usuarios locales que puedan listar procesos (sin `hidepid=2`) pueden leer la cookie y la
dirección; en un equipo compartido pegue un token AAS que ya tenga.

**Qué es realmente "solo gratis"**: apkeep pide la app al endpoint de *compra* de Google Play
(tipo de oferta `ot=1`), igual para apps gratis y de pago; no se comprueba ningún precio. Una app
de pago falla solo porque Google Play no entrega sin confirmación de pago. Una app **gratis** se
**añade a la biblioteca de Google de la cuenta**; por eso axross pregunta antes de la primera
descarga de cada app. No hay comprobación previa del precio (apkeep no muestra detalles). Use una
cuenta sin medio de pago.

Solo gratuitas: apkeep pide a Google Play la oferta *gratuita*. Una app de pago, una no
disponible para el país de la cuenta o el perfil de dispositivo, o un nombre de paquete
erróneo terminan en «Invalid app response»; axross lo dice con palabras.

Las opciones (perfil `px_9a` para arm64-v8a o `google_kiwi_x86_64`, idioma, zona horaria, APK
divididos, OBB, `.dm`, un archivo de propiedades de dispositivo exportado por usted, al menos
3 s entre peticiones, aceptar las condiciones de Google) se validan antes de llegar al
programa; los datos de perfiles de proyectos con licencia GPL no están en axross.

Resultado: `<destino>/google-play/PKG-VERSION/` con `base.apk`, `split_*.apk`, OBB si se pidió
e `info.json` (tienda `google-play`, nombre, versión y SHA-256 del programa, clase de cuenta
`google-account-aas-token` - nunca la dirección). Cada APK se comprueba con el mismo verificador
que las demás fuentes (v1/v2/v3), todas deben tener un firmante y el nombre del paquete debe
coincidir. Google Play no publica hash; `info.json` lo indica.

### App Store

1. Elija *App Store*, *Activar…*, luego *Iniciar sesión…* (ofrece antes la descarga del
   programa si hace falta). No disponible en Windows - el inicio de sesión necesita un
   pseudo-terminal; la ventana lo dice.
2. Indique el Apple ID y la contraseña de la cuenta **aparte**; sigue la pregunta del código
   2FA (también si fue erróneo). El primer inicio de sesión puede tardar unos minutos.
3. Busque por nombre o bundle id, elija la app y pulse *Descargar*. Una app de pago no se puede
   elegir. Para una app gratuita sin licencia en la cuenta, axross pregunta una vez, por esa
   app, si debe obtener la licencia gratuita.

**No se guarda nada.** El Apple ID y la contraseña se teclean una vez, a través de un
pseudo-terminal, en las preguntas propias de ipatool: no en la línea de órdenes, no en el
entorno, no en el registro. ipatool guarda la contraseña en *su* llavero para reconectar - es
un archivo en una carpeta privada (0700) de esta sesión, protegido por una frase aleatoria que
también pasa por el pseudo-terminal. Al *Cerrar sesión* y al terminar axross se revoca la
sesión, se sobrescriben los archivos y se borra la carpeta. La sesión siguiente vuelve a
pedirlo. En Linux el Secret Service queda inalcanzable para el programa; en macOS ipatool usa
siempre el llavero de inicio de sesión y su elemento se elimina con el revoke al cerrar sesión
(punto abierto, ver abajo).

El IPA sigue **cifrado con FairPlay**: nada lo descifra. Se analiza (`analysis.json`,
`analysis.md`, con `cryptid`) y se guarda como `<destino>/app-store/BUNDLE-VERSION/` con
`app.ipa` e `info.json` (tienda `app-store`, programa, `fairplay_encrypted`, clase de cuenta
`apple-id-session` - nunca el Apple ID; el Apple ID que ipatool escribe en el
`iTunesMetadata.plist` del IPA no pasa al informe).

### Privacidad

Ninguna dirección, token, contraseña, código o cookie aparece en un registro, informe de fallo,
`info.json`, informe, ajuste, texto de error ni en las superficies MCP / headless: cada texto se
limpia de las formas de token (`aas_et/`, `oauth2_4/`, `ya29.`) y de los valores en uso antes de
registrarse o mostrarse; también las cadenas de excepciones, excepciones no capturadas, avisos, stderr y el registro de
fallos. **MCP y scripts**: todos los secretos de la cuenta están en el servicio de llavero
`axross-fetch-app`, que solo lee `core/fetch_app/account.py`; una valla en tiempo de ejecución
(`core/import_guard.py`), instalada antes de cualquier código del usuario en el proceso hijo de
scripts y en los procesos MCP, rechaza importar los módulos de cuenta, `keyring` y
`core.credentials` a código ajeno. **No es un sandbox**: un script corre como el mismo usuario.
Los ajustes llevan un HMAC con clave en el llavero contra falsificación escribiendo el archivo;
`--fetch-yes` nunca responde al texto de riesgo. Las pruebas plantan
secretos y buscan en cada registro y archivo.

### Línea de órdenes

```
axross --fetch-status
axross --fetch-enable google|apple            # muestra el texto de riesgo y pregunta
axross --fetch-tool-install apkeep|ipatool    # muestra URL y SHA-256 y pregunta
axross --fetch-login google                   # pide dirección y token en el terminal
axross --fetch-list google-play:com.example.app
axross --fetch-app google-play:com.example.app [--fetch-no-splits] [--fetch-obb] [--fetch-locale es_ES]
        [--fetch-timezone UTC] [--fetch-abi arm64-v8a|x86_64] [--fetch-accept-tos] [--fetch-output CARPETA]
axross --fetch-app app-store:com.example.app [--fetch-platform iphone|ipad]   # pide Apple ID, contraseña, 2FA
axross --fetch-search "nombre" --fetch-store app-store
axross --fetch-logout google
```

Las contraseñas y los tokens solo se leen en el terminal (ninguna opción los toma);
`--fetch-yes` responde a las confirmaciones. Un comando del App Store inicia sesión para su
ejecución y la cierra al terminar.

### Fijación de firmantes y ejecuciones

Fijación de firmantes (GitHub, GitLab y Google Play, clave `google-play:PAQUETE`): la primera
descarga muestra la huella SHA-256 del firmante y solo la fija cuando acepta exactamente esa
huella (`--fetch-trust-signer FP`, un sí en el terminal o el diálogo). Un firmante distinto más
tarde se rechaza hasta que acepte el cambio. Ctrl-D en una pregunta es un abandono.
`axross --fetch-forget-pin ORIGEN` (`github:o/r`, una dirección o `google-play:PKG`) o
*Olvidar fijación* en el diálogo (se ofrece cuando cambia el id numérico de un repositorio:
proyecto renombrado o registrado de nuevo) hace que la siguiente descarga vuelva a ser una
primera. Las fijaciones llevan la hora de la decisión: una ventana antigua nunca sobrescribe una
más nueva y una fijación olvidada sigue olvidada. El programa se ejecuta desde lo que se calculó
(archivo sellado en memoria; en macOS una copia privada 0700). Una pregunta (2FA, licencia,
biblioteca) se cierra sola a los 3 minutos (respuesta: no). El archivo `seen.json` guarda el
último estado visto de cada repositorio contra retrocesos.

### Puntos abiertos

- **El inicio de sesión de App Store es EXPERIMENTAL**: aún no verificado en vivo contra Apple.
- **macOS y el llavero**: ipatool usa siempre el llavero de inicio de sesión (sin opción para otro).
  El elemento `ipatool-auth.service` está desde el login hasta cerrar sesión / terminar axross
  (revoke y `security delete-generic-password`), y tras un fallo hasta el próximo arranque del
  código de App Store (archivo marcador) o `--fetch-logout apple`. Un login propio de ipatool no
  se sobrescribe (se rechaza). La caché de Apple de ipatool se borra al cerrar sesión.
- La cookie de Google Play está en la línea de órdenes durante el canje (véase arriba).
- Auditoría de dependencias (OSV) de apkeep e ipatool: `security/osv/`; quedan abiertos solo avisos
  de confianza TLS, relevantes para un atacante de red con certificado de Google/Apple.
- **No verificado en vivo** (no se usó ninguna cuenta): que ipatool respete la carpeta de estado
  privada en cada sistema y qué archivos guardan la sesión; la carpeta se borra entera.
- apkeep no tiene compilación para macOS; las de Linux necesitan glibc 2.38 o posterior.
- Los `.sig` OpenPGP junto a los archivos de apkeep se registran, no se comprueban: el SHA-256
  fijado es el ancla de confianza.
