# Arquitectura — Qubitor

> Trabajo Práctico Integrador — Desarrollo de Software Cloud, UTN FRLP (2026)
> Versión final (defensa del 30/11/2026). Reemplaza a la del Checkpoint 1 (28/09/2026).

## 1. Alcance del documento

Este documento describe la arquitectura técnica y la infraestructura cloud de Qubitor tal como está desplegada para la defensa final: componentes, servicios por componente, flujo de un escaneo, API, modelo de datos, seguridad, despliegue, costos, riesgos y las decisiones de diseño principales.

### Qué cambió desde el Checkpoint 1

| Checkpoint 1 | Versión final | Por qué |
|---|---|---|
| Una sola API que escanea en una tarea en segundo plano (`BackgroundTasks`) | API y **scan-worker** separados, comunicados por una **cola** (Upstash Redis + RQ) | Un escaneo tarda hasta minutos: en la API bloqueaba memoria y se perdía si Render reiniciaba el servicio. La cola da reintentos y una cola de errores. |
| Los motores corren en el mismo proceso que la API | El worker corre en un **contenedor Docker separado de la API**, con usuario sin privilegios | Qubitor ejecuta herramientas sobre código ajeno que no es de confianza. El contenedor no separa las credenciales del worker de los motores: ver «Seguridad». |
| Todo se guarda en Postgres | Reportes (PDF, JSON) y CBOM en un **bucket S3-compatible** (Supabase Storage; el código también funciona con Cloudflare R2); caché de OSV en **Cloudflare KV** | Los archivos no son datos relacionales, y la caché es clave-valor con vencimiento. |
| Escaneo por webhook «a futuro» | **Cloudflare Worker** que recibe los webhooks de GitHub y dispara el escaneo en cada push | Recibir webhooks no requiere un servidor encendido todo el día. |
| Un usuario pertenece a una organización y no hay roles | **Organizaciones con varios miembros** y roles admin / member tomados de Clerk | Pedido de la versión final del plan. |
| Frontend en Cloudflare Pages | Frontend como archivos estáticos en **Cloudflare Workers** | Mismo CDN y capa gratuita; un solo producto para el frontend y los Workers. |

## 2. Arquitectura general

```
                         ┌──────────────────────────┐
  Navegador ───────────► │ Cloudflare Workers       │  frontend React (archivos estáticos)
                         └────────────┬─────────────┘
                                      │ HTTPS + JWT de Clerk
                                      ▼
  GitHub ── push ──► Worker de   ┌──────────────────┐        ┌────────────────────────┐
                     webhooks ──►│ Render: API      │ ─────► │ Supabase: Postgres     │
                     (HMAC)      │ FastAPI          │        │ (RLS: ver Seguridad)   │
                                 └────────┬─────────┘        └────────────────────────┘
                                          │ encola                        ▲
                                          ▼                               │
                                 ┌──────────────────┐                     │
                                 │ Upstash Redis    │                     │
                                 │ (cola, RQ)       │                     │
                                 └────────┬─────────┘                     │
                                          ▼                               │
                                 ┌──────────────────┐  guarda hallazgos   │
                                 │ Render: worker   │ ────────────────────┘
                                 │ (Docker sin root)│
                                 └──┬────┬─────┬────┘
                                    │    │     │
                     Gemini API ◄───┘    │     └───► Supabase Storage: reportes y CBOM
                     (triage)            ▼            (URLs firmadas de 10 min)
                                 Cloudflare KV: caché de OSV (24 h)

  Worker keep-alive (cron 10 min) ── GET /health ──► API ◄── GET /health ── Better Stack (uptime)
  Clerk: login con GitHub, organizaciones y roles (el frontend lo usa; la API valida sus JWT)
```

### Responsabilidad de cada pieza

- **Frontend:** SPA en React + Vite + TypeScript. Solo habla con la API y con Clerk; no tiene credenciales de otros servicios ni lógica de negocio sensible.
- **API (FastAPI en Render):** valida el JWT de Clerk, aplica los roles, expone los datos y **encola** los escaneos. Responde enseguida: nunca escanea.
- **Cola (Upstash Redis + RQ):** desacopla la API del worker. Si el worker está ocupado o reiniciando, los escaneos esperan en la cola en lugar de perderse.
- **Scan-worker (Docker en Render):** clona el repo, corre los motores, hace el triage con IA, calcula el Risk Score, guarda los hallazgos y los reportes, y borra el clon.
- **Postgres (Supabase):** datos relacionales: organizaciones, usuarios, membresías, repositorios, escaneos y hallazgos.
- **Bucket S3-compatible (Supabase Storage):** archivos generados (reportes y CBOM). El código usa la API de S3, así que también funciona con Cloudflare R2 o MinIO cambiando `R2_ENDPOINT`.
- **KV (Cloudflare):** caché de las consultas a OSV.
- **Workers de Cloudflare:** webhook de GitHub y keep-alive de la API.

Todo el tráfico entre componentes viaja por TLS.

## 3. Infraestructura por componente y justificación

La materia presenta los servicios de AWS; el proyecto usa sus equivalentes con capa gratuita.

| Componente | Servicio | Equivalente en AWS | Módulo | Rol y justificación |
|---|---|---|---|---|
| Frontend | Cloudflare Workers (archivos estáticos) | S3 + CloudFront | B | CDN global, SSL automático y protección DDoS sin servidores propios. |
| API | Render (Web Service, Python) | ECS / App Runner | A | Despliegue continuo desde GitHub y variables de entorno por servicio. |
| Cola de escaneos | Upstash Redis + RQ | SQS | A | Desacopla la API del worker, con reintentos (2), timeout por trabajo (5 min) y cola de errores (se conserva 7 días). |
| Scan-worker | Render (servicio Docker) | ECS / Fargate | A y C | Imagen con Bandit, Semgrep y git; corre con un usuario sin privilegios porque analiza código que no es de confianza. |
| Base de datos | Supabase (Postgres) | RDS | A | Postgres administrado con backups automáticos. RLS bloquea la Data API de Supabase, no a la API de Qubitor (ver «Seguridad»). |
| Reportes y CBOM | Supabase Storage (S3-compatible; también funciona con Cloudflare R2) | S3 | D | Almacenamiento de objetos; se descargan con URLs firmadas que vencen en 10 minutos. Un bucket por entorno, en el proyecto de Supabase de cada uno. |
| Caché de OSV | Cloudflare KV (clave-valor) | DynamoDB | D | Guarda la respuesta de OSV por `ecosistema|paquete|versión` con vencimiento de 24 h, para no repetir consultas. |
| Webhook de GitHub | Cloudflare Worker | Lambda + API Gateway | E | Verifica la firma de GitHub y avisa a la API; corre solo cuando llega un push. |
| IA | Gemini API (salida estructurada) | Bedrock | E | Triage de hallazgos y resumen ejecutivo, con caché y fallback si se agota la cuota. |
| Autenticación | Clerk | Cognito | A y B | Login con GitHub, organizaciones, invitaciones y roles, sin manejar contraseñas propias. |
| Keep-alive | Cloudflare Worker con Cron Trigger | EventBridge + Lambda | B | Ping a `/health` cada 10 minutos para que Render free no apague la API. |
| Observabilidad | Better Stack | CloudWatch | B | Logs centralizados y monitoreo de disponibilidad con alertas. |
| CI | GitHub Actions | CodeBuild / CodePipeline | B | Lint y build del frontend y `pytest` del backend en cada pull request. |

## 4. Flujo de escaneo end-to-end

```
POST /repositories/{id}/scans  →  cola (Redis)  →  scan-worker
   │
   ▼
[1] Clonado      git clone --depth 1 en un directorio temporal (límite 50 MB, 120 s)
[2] Motores      SAST │ SCA │ Secretos │ Criptografía, en paralelo
[3] Normalizar   severidad unificada y deduplicación por fingerprint
[4] Triage IA    Gemini: ¿falso positivo?, severidad real y remediación
[5] Risk Score   puntaje 0–100 y nota A–F
[6] Guardar      hallazgos en Postgres; reporte JSON/PDF y CBOM en el bucket
   │
   ▼
Se borra el clon: Qubitor no conserva el código de los usuarios.
```

1. **Disparo.** Un usuario lanza el escaneo desde el frontend, o GitHub avisa de un push al Worker de webhooks, que lo reenvía firmado a la API. La API crea el registro en `scans` con estado `queued`, publica el trabajo en la cola y responde al instante con el id.
2. **Ejecución.** El worker toma el trabajo, pasa el escaneo a `running`, clona el repo y corre los cuatro motores en paralelo. Todos cumplen el mismo contrato (`backend/app/engines/base.py`): reciben la ruta del repo y devuelven una lista de `Finding`.
3. **Fallas parciales.** Si un motor falla, el error queda en `scans.engine_errors` y los demás siguen: un escaneo parcial es mejor que ninguno. Solo si fallan todos, o falla el clonado, el escaneo termina en `failed`. RQ reintenta el trabajo hasta 2 veces.
4. **Normalización y triage.** Los hallazgos se deduplican por fingerprint (hash de motor, regla, archivo y línea). A Gemini se le envía cada hallazgo con un fragmento mínimo de código, nunca el repo completo, y con los secretos siempre enmascarados.
5. **Resultado.** Se calcula el Risk Score, se guardan los hallazgos en Postgres y los reportes en el bucket, y el escaneo pasa a `completed`. El frontend consulta el progreso por etapa (polling a `/scans/{id}`).

### Risk Score

```
penalización = Σ peso(severidad)   # hallazgos abiertos y no marcados como falso positivo
risk_score   = max(0, 100 − penalización)
pesos: critical 10 · high 5 · medium 2 · low 0,5 · info 0
nota:  A ≥ 90 · B ≥ 75 · C ≥ 60 · D ≥ 40 · F < 40
```

## 5. API

Todos los endpoints, salvo `/health` y el webhook interno, requieren un JWT válido de Clerk. La organización y el rol salen del token en cada pedido.

| Método | Endpoint | Descripción |
|---|---|---|
| GET | `/health` | Health check (Render, keep-alive y Better Stack). |
| GET | `/me` | Usuario, rol, organización activa y permisos. |
| GET | `/organization/members` | Miembros de la organización con su rol y última actividad. |
| GET | `/repositories` | Repositorios conectados por la organización. |
| POST | `/repositories` | Conecta un repo público por URL. Solo admin. |
| GET | `/github/repositories` | Repos del usuario en GitHub (OAuth vía Clerk). |
| POST | `/github/repositories` | Conecta uno de esos repos. Solo admin. |
| POST | `/repositories/{id}/scans` | Encola un escaneo. |
| GET | `/repositories/{id}/history` | Historial de escaneos y evolución del Risk Score. |
| GET | `/scans/{id}` | Estado y progreso del escaneo. |
| GET | `/scans/{id}/findings` | Hallazgos del escaneo. |
| GET | `/scans/{id}/summary` | Resumen ejecutivo generado con IA. |
| GET | `/scans/{id}/report` | URLs firmadas para descargar el reporte en JSON y PDF y el CBOM en CycloneDX. |
| PATCH | `/findings/{id}` | Marca un hallazgo como resuelto o falso positivo. |
| POST | `/internal/github/push` | Uso interno del Worker de webhooks; se autentica con firma HMAC, no con JWT. |

## 6. Modelo de datos

Cada dato vive en el almacenamiento que mejor le sirve:

| Dónde | Qué guarda |
|---|---|
| Postgres (Supabase) | Organizaciones, usuarios, membresías, repositorios, escaneos y hallazgos. |
| Bucket (Supabase Storage) | Reporte en PDF y JSON y CBOM en CycloneDX 1.6, uno por escaneo. |
| KV | Respuestas de OSV por `ecosistema|paquete|versión`, con vencimiento de 24 h. |
| Redis (Upstash) | Trabajos de la cola mientras esperan o fallaron. No es almacenamiento permanente. |

### Tablas

| Tabla | Campos principales |
|---|---|
| `organizations` | `id`, `name`, `clerk_org_id` (o `user:<id>` para la organización personal). |
| `users` | `id`, `clerk_user_id`, `organization_id` (organización activa). No guarda nombre ni email: se piden a Clerk cuando hacen falta. |
| `memberships` | `user_id`, `organization_id`, `role` (admin/member), `created_at`, `last_seen_at`. |
| `repositories` | `id`, `organization_id`, `full_name`, `url`, `default_branch`, `is_private`, `connected_by_user_id`. |
| `scans` | `id`, `repository_id`, `status` (queued/running/completed/failed), `commit_sha`, `risk_score`, `grade`, `engine_errors`, `error`, `ai_summary`, fechas. |
| `findings` | `id`, `scan_id`, `fingerprint`, `engine`, `rule_id`, `title`, `severity`, `file_path`, `line`, `snippet`, `description`, `cwe`, `cve`, `metadata`, `status` (open/resolved/false_positive) y los campos del triage (`ai_is_false_positive`, `ai_adjusted_severity`, `ai_explanation`, `ai_remediation`). |

### Relaciones

```
organizations 1───N memberships N───1 users
organizations 1───N repositories
repositories  1───N scans
scans         1───N findings
```

Las migraciones se manejan con Alembic (`backend/alembic`).

## 7. Seguridad

- **Autenticación y roles:** Clerk emite el JWT y la API lo valida con las claves públicas de Clerk (JWKS). El rol sale del token: un admin conecta repositorios; un member ve, escanea y marca hallazgos. Si el token trae organización pero no rol, se lo trata como member.
- **Aislamiento entre organizaciones:** lo hace la aplicación: cada consulta filtra por la organización del token (probado con tests de IDOR en la CI). Row Level Security está activado en todas las tablas, pero **no protege a la API**: la API se conecta como dueña de las tablas (que saltea RLS) y no define `app.current_org_id`. RLS solo bloquea el acceso por la Data API de Supabase (`anon` y `authenticated`). Pendiente: un rol de la API que no sea dueño y `SET LOCAL app.current_org_id` por transacción.
- **Contenedor de escaneo:** corre como usuario sin privilegios y el código de la app es de solo lectura. Bandit, Semgrep y git reciben un entorno mínimo, sin `DATABASE_URL`, `REDIS_URL`, `GEMINI_API_KEY` ni las claves del bucket. Pero los motores corren en el mismo proceso que el worker, que sí tiene esas credenciales: una falla explotable en una herramienta o librería de parseo daría acceso a ellas. No es un sandbox.
- **Webhook:** el Worker verifica la firma HMAC de GitHub y reenvía el evento a la API con su propia firma HMAC con timestamp (`INTERNAL_WEBHOOK_SECRET`). El Worker no tiene acceso a Redis ni a la base. El secreto de GitHub es **uno solo para todos los webhooks**: quien lo conozca puede firmar un push de cualquier repo. Por eso el Worker solo acepta los repos de `ALLOWED_REPOSITORIES` y la API aplica el límite de escaneos por organización. No es apto para varios clientes hasta tener un secreto por repo u organización (o una GitHub App).
- **IA:** la marca de falso positivo de Gemini es una sugerencia y no saca el hallazgo del Risk Score; la severidad cambia como máximo un nivel; secretos, dependencias y críticos nunca se sugieren como falso positivo.
- **Código ajeno:** el worker corre en Docker con un usuario sin privilegios, clona con límite de tamaño y de tiempo, no sigue enlaces simbólicos fuera del repo y borra el clon al terminar.
- **Secretos encontrados:** se enmascaran antes de guardarse y antes de enviarse a la IA. A Gemini nunca llega el repo completo.
- **Reportes:** el bucket es privado; solo se descarga con URLs firmadas que vencen a los 10 minutos.
- **Secretos propios:** todas las credenciales (`DATABASE_URL`, `REDIS_URL`, `GEMINI_API_KEY`, `CLERK_SECRET_KEY`, `R2_*` (credenciales S3 del bucket), `CF_*`) son variables de entorno en Render y Cloudflare. Ninguna está en el repo; `.env` está en `.gitignore`.
- **CORS** restringido a la URL del frontend (`CORS_ORIGINS`).
- **Trazabilidad:** todo el código generado con IA queda registrado en `docs/AI-DECISIONS.md` con su revisión humana.

## 8. Despliegue y CI/CD

| Pieza | Dónde | Cómo |
|---|---|---|
| Frontend | Cloudflare Workers | `npm run build` y `wrangler deploy` con los archivos estáticos. |
| API | Render (Web Service) | `uvicorn app.main:app`, despliegue automático desde `main` (producción) y `develop` (staging). |
| Scan-worker | Render (servicio Docker) | `backend/worker/Dockerfile`, despliegue automático desde `main` (producción) y `develop` (staging). |
| Base de datos | Supabase, un proyecto por entorno | Tablas creadas con `alembic upgrade head` contra cada entorno. Render se conecta por el session pooler (no sale por IPv6). |
| Workers | Cloudflare | `infra/webhook-worker` e `infra/worker-keepalive`, cada uno con su `wrangler`. Apuntan a producción. |

Hay dos entornos desplegados en Render, definidos en [`render.yaml`](../render.yaml):

| Entorno | Rama | Servicios | Base, cola y bucket |
|---|---|---|---|
| Producción | `main` | `qubitor-api`, `qubitor-scan-worker` | Propios de producción |
| Staging | `develop` | `qubitor-api-staging`, `qubitor-scan-worker-staging` | Propios de staging: nunca apunta a los de producción |

Comparten la caché de OSV (datos públicos), la aplicación de Clerk y la API key de Gemini. Staging no tiene frontend ni keep-alive propios: se prueba con el frontend local apuntando a su API y se duerme cuando no se usa. Cada cambio pasa primero por staging (`feature/*` → `develop`) y después llega a producción con un PR de `develop` a `main`. Detalle de cada entorno y cómo recrearlo: [deploy.md](deploy.md).

Para desarrollo, cada integrante corre el backend y el frontend en local con su `.env`; sin `VITE_API_URL`, el frontend usa datos de ejemplo.

### CI (GitHub Actions)

En cada pull request y en cada push a `main` y a `develop` corren el lint y el build del frontend y `pytest` del backend. Render despliega cada entorno solo si la CI de ese commit pasó en verde. Para mergear hace falta la CI en verde y la aprobación de otro integrante.

## 9. Escalabilidad y costos

Toda la infraestructura está en planes gratuitos.

| Servicio | Límite del plan gratuito | Cuándo escalar |
|---|---|---|
| Render | 512 MB de RAM; se apaga tras 15 min sin tráfico; 750 h/mes compartidas entre los cuatro servicios (staging duerme cuando no se usa). | Con usuarios concurrentes: plan pago o más instancias del worker (la cola permite sumar workers sin tocar la API). |
| Supabase | 500 MB de base. | Al acumular muchos escaneos históricos. |
| Upstash Redis | Cantidad diaria de comandos limitada. | Con muchos escaneos por día. |
| Supabase Storage | 1 GB de almacenamiento por proyecto. | Con miles de reportes guardados; se puede agregar una regla de vencimiento. |
| Cloudflare KV | 100.000 lecturas y 1.000 escrituras por día. | Con muchos paquetes distintos por día. |
| Cloudflare Workers | 100.000 pedidos por día. | Prácticamente no hace falta para el alcance del TP. |
| Gemini API | Pedidos por minuto y por día limitados. | Si la cuota no alcanza en las demos; ya hay caché y fallback a la severidad original. |

El keep-alive solo pingea entre las 12 y las 23:59 UTC (de 9 a 21 en Argentina) y de noche deja dormir la API, para no gastar las horas mensuales de Render cuando nadie usa la app.

## 10. Riesgos y mitigaciones

| Riesgo | Impacto | Mitigación |
|---|---|---|
| Render free sin memoria al escanear | El worker se reinicia y el escaneo falla | Clonado superficial, límite de 50 MB, timeout por trabajo y reintentos de la cola. |
| Cold start de Render en la demo | Primer pedido lento | Keep-alive cada 10 minutos. |
| Cuota de Gemini agotada | Hallazgos sin triage | Caché por fingerprint y fallback a la severidad original del motor. |
| OSV lento o caído | SCA tarda o falla | Caché en KV de 24 h; si falla, el resto de los motores sigue. |
| Código malicioso en un repo escaneado | Lectura de archivos del servidor o consumo de recursos | Contenedor sin privilegios, sin seguir enlaces simbólicos, límites de tamaño y tiempo. |
| Filtración de código o secretos de usuarios | Exposición de datos de clientes | No se guarda el código, se borra el clon, los secretos se enmascaran y los reportes solo se bajan con URL firmada. |
| Código generado por IA con errores | Bugs difíciles de rastrear | `AI-DECISIONS.md`, tests obligatorios y revisión cruzada en cada PR. |

## 11. Decisiones de diseño

### SQL y NoSQL: qué va en cada uno

- **Postgres (SQL)** para los datos del negocio. Escaneos, hallazgos y repositorios tienen relaciones (organización → repo → escaneo → hallazgo) y se consultan con filtros, uniones y agregados: hallazgos por severidad, evolución del Risk Score, aislamiento por organización (en las consultas de la API; RLS cubre la Data API de Supabase). Necesitan integridad referencial y transacciones.
- **KV (NoSQL clave-valor)** para la caché de OSV. Se accede siempre por una clave exacta (`ecosistema|paquete|versión`), no hay relaciones ni consultas, el dato puede perderse sin daño (se vuelve a pedir a OSV) y necesita vencimiento automático. KV lo resuelve con TTL nativo y lecturas rápidas desde el borde de la red. En Postgres habría que armar la expiración a mano y se mezclaría información descartable con la del negocio.

### Por qué una cola y no una tarea en segundo plano

Con `BackgroundTasks` el escaneo corría dentro del proceso de la API: competía por los 512 MB con los pedidos de los usuarios, y si Render reiniciaba el servicio el escaneo se perdía sin rastro. Con la cola, la API solo encola y responde; el worker escala por separado; los trabajos sobreviven a reinicios, se reintentan y los que fallan quedan en la cola de errores para revisarlos.

### Por qué los reportes van a un bucket y no a la base

Un PDF o un CBOM son archivos que se escriben una vez y se descargan enteros. Guardarlos en Postgres ocupa la cuota de 500 MB con datos que nunca se consultan por dentro. En un bucket, el navegador los descarga directo con una URL firmada, sin pasar por la API.

### Por qué un Worker para los webhooks

GitHub manda un webhook por push, de forma esporádica. Un Worker serverless solo consume recursos cuando llega uno y filtra en el borde lo que no hace falta procesar: firmas inválidas, eventos que no son push y ramas que no son la principal. Así a la API solo le llegan eventos válidos, firmados con un secreto que GitHub no conoce. La API sigue teniendo que estar despierta para encolar el escaneo; de eso se encarga el keep-alive.

### Por qué Render y no funciones serverless (FaaS) para el backend

El criterio es dónde encaja cada carga. Serverless sirve para trabajo corto, esporádico y sin estado; el backend de Qubitor tiene dos piezas que no son así.

**El scan-worker no entra en el modelo de una función:**

- **Ejecuta binarios y usa disco.** Clona el repo con `git`, corre Bandit y Semgrep como procesos aparte y trabaja sobre el clon en disco. Por eso es una imagen Docker propia. Cloudflare Workers no puede lanzar procesos ni correr binarios; Lambda acepta contenedores, pero con disco temporal limitado y más configuración.
- **Un escaneo dura minutos.** El clonado tiene un límite de 120 s, cada trabajo de la cola 5 minutos y el triage con Gemini hasta 90 s. Las funciones tienen topes de tiempo y CPU por invocación y cobran por segundo de ejecución: un trabajo largo y pesado es justo el caso para el que no están pensadas.
- **Consume una cola.** Es un proceso que queda vivo escuchando Redis con RQ, con reintentos y cola de errores. En FaaS habría que reemplazarlo por disparadores de cola y rehacer ese manejo.
- **Analiza código ajeno.** Con un contenedor propio se controla la imagen: usuario sin privilegios y el código de la app en solo lectura (ver «Seguridad»).

**La API es una app FastAPI común:**

- En un proceso que queda encendido, las conexiones a Postgres y a Redis se abren una vez y se reutilizan. En FaaS, cada arranque en frío las vuelve a abrir.
- Corre igual en local que en producción (`uvicorn`), sin adaptadores para un runtime serverless.

**Además:** Render da despliegue continuo desde GitHub condicionado a la CI, varios entornos (staging y producción) descritos en `render.yaml`, y un plan gratuito. Es el equivalente a ECS/Fargate o App Runner en AWS, que es lo que corresponde para contenedores de larga duración.

**Costo de esta decisión:** en el plan gratuito los servicios se duermen tras 15 minutos sin tráfico (lo resuelve el keep-alive en producción) y tienen 512 MB de RAM, que un repo grande puede agotar (lo mitigan el clonado superficial, el límite de 50 MB y los reintentos). Ver «Riesgos y mitigaciones».

### Por qué Cloudflare

Cloudflare se usa para las piezas que sí encajan en serverless o en el borde de la red:

- **Frontend (Workers Static Assets):** es una SPA estática. Tiene CDN global, SSL automático y protección DDoS sin servidor propio, y es el mismo producto que los Workers (antes estaba en Pages).
- **Webhook de GitHub (Worker):** carga esporádica que se filtra en el borde. Ver «Por qué un Worker para los webhooks».
- **Keep-alive (Worker con Cron Trigger):** una tarea programada mínima, el equivalente a EventBridge + Lambda. Solo pingea de 12 a 23:59 UTC (de 9 a 21 en Argentina) para no gastar las horas de Render.
- **Caché de OSV (KV):** clave-valor con vencimiento nativo y lecturas rápidas. Ver «SQL y NoSQL».

Los límites gratuitos (100.000 pedidos por día en Workers, 100.000 lecturas diarias en KV) sobran para el alcance del TP.

**En resumen:** serverless donde la carga es corta, esporádica y sin estado (webhook, cron y frontend estático en Cloudflare), y contenedores de larga duración donde el trabajo es pesado, largo y necesita binarios y disco (escaneo y API en Render). La cola desacopla las dos partes: el worker puede escalar sin tocar la API.
