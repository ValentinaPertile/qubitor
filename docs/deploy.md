# Deploy en Render: staging y producción

Qubitor tiene dos entornos desplegados en Render, cada uno con su API y su scan-worker:

| Entorno | Rama | Servicios en Render | Cuándo despliega |
|---|---|---|---|
| `staging` | `develop` | `qubitor-api-staging`, `qubitor-scan-worker-staging` | Cuando la CI pasa en verde para un commit de `develop`. |
| `production` | `main` | `qubitor-api`, `qubitor-scan-worker` | Cuando la CI pasa en verde para un commit de `main`. |

Flujo: `feature/*` → PR a `develop` → se prueba en staging → PR de `develop` a `main` → producción. Cómo abrir y mergear cada PR (incluida la estrategia de merge): [CONTRIBUTING.md](CONTRIBUTING.md#3-pull-requests).

La configuración de los cuatro servicios está descrita como código en [`render.yaml`](../render.yaml), con el formato de Blueprint de Render. Los servicios **se crearon a mano en el panel siguiendo ese archivo**, no sincronizando el Blueprint: ver [Cómo se crearon los servicios](#cómo-se-crearon-los-servicios). Si se cambia la configuración de un servicio en el panel, hay que reflejarlo también en `render.yaml`.

## Cuándo despliega Render

Render está conectado directo a este repo mediante la app de Render en GitHub. Cada servicio tiene el auto-deploy en **After CI Checks Pass** (`autoDeployTrigger: checksPass` en `render.yaml`):

```
merge en develop / main ──▶ CI (GitHub Actions) en verde ──▶ Render despliega
```

- La CI corre en cada push a `main` y a `develop` (`.github/workflows/ci.yml`). Render espera a que terminen los jobs de ese commit y solo despliega si pasaron todos.
- Si la CI queda en rojo, Render no despliega y el entorno sigue con la versión anterior. Se arregla con otro PR; no hace falta tocar Render.
- Para desplegar sin esperar, o volver a intentar: Render → servicio → **Manual Deploy** → *Deploy latest commit*.

## Qué está en Render y qué no

- **En Render:** la API (Python, `uvicorn app.main:app`) y el scan-worker (Docker, `backend/worker/Dockerfile`) de cada entorno, con su health check en `/health`. El scan-worker es un Web Service y no un Background Worker porque los workers de Render no tienen plan free.
- **Fuera de Render, uno por entorno:** la base (un proyecto de Supabase por entorno), la cola (una base de Upstash Redis por entorno) y el bucket de reportes (Supabase Storage del proyecto de cada entorno). Staging nunca apunta a los de producción.
- **Compartido entre los dos entornos:**
  - La caché de OSV en Cloudflare KV, porque guarda datos públicos.
  - La aplicación de Clerk (instancia de desarrollo, la que acepta `localhost`). La API solo la usa para validar los tokens: los datos de cada entorno quedan en su propia base. Los usuarios y las organizaciones sí son los mismos en los dos entornos.
  - La API key de Gemini: staging y producción consumen la misma cuota.
- **En Cloudflare (solo producción):** el frontend, el webhook-worker y el keep-alive apuntan a producción. Staging no tiene frontend propio: se prueba con el frontend local (`VITE_API_URL` = URL de `qubitor-api-staging`), por eso su `CORS_ORIGINS` es `http://localhost:5173`. Staging no tiene keep-alive y se duerme tras 15 minutos sin tráfico.

## Plan y región

Todo en plan `free` y región `oregon`. Los cuatro Web Services comparten las 750 h/mes del workspace: el keep-alive mantiene despierta solo producción y staging duerme cuando no se usa. **No sumar los servicios de staging a los `TARGETS` del keep-alive**: las horas no alcanzan para tener los cuatro despiertos. La región no se puede cambiar después de crear un servicio.

## Cómo se crearon los servicios

Los servicios de producción ya existían antes de `render.yaml`. Para no arriesgarlos, los de staging también se crearon a mano (**New → Web Service**) con los valores del archivo:

| Campo | `qubitor-api-staging` | `qubitor-scan-worker-staging` |
|---|---|---|
| Branch | `develop` | `develop` |
| Root Directory | `backend` | `backend` |
| Runtime | Python | Docker |
| Build / Dockerfile | `pip install -r requirements.txt` | `./worker/Dockerfile`, contexto `.` |
| Start Command | `uvicorn app.main:app --host 0.0.0.0 --port $PORT` | (el de la imagen) |
| Health Check Path | `/health` | `/health` |
| Región / plan | Oregon / Free | Oregon / Free |
| Auto-Deploy | After CI Checks Pass | After CI Checks Pass |

La configuración no secreta de `qubitor-staging-config` (`PYTHON_VERSION`, `CORS_ORIGINS`, `AUTH_DISABLED`, `GITHUB_PRIVATE_REPOS`, `SEMGREP_ENABLED`) se carga en **Environment** de cada servicio, junto con los secretos de la tabla de abajo.

> **No sincronizar el Blueprint sin revisar el plan.** Si alguien crea un Blueprint desde `render.yaml` (**New → Blueprint**), Render intenta crear los cuatro servicios. Antes de **Apply**, revisar la lista de cambios: si propone crear `qubitor-api` o `qubitor-scan-worker`, cancelar. Crearía servicios duplicados con otra URL y habría que actualizar `VITE_API_URL` del frontend, `TARGETS` del keep-alive y `QUBITOR_API_URL` del webhook-worker.

## Preparar un entorno nuevo

Pasos que se siguieron para staging. Sirven para recrearlo o para armar otro entorno.

1. **Base:** crear un proyecto de Supabase (región us-west, cerca de Oregon) y copiar la URL del **session pooler** con el formato `postgresql+psycopg://postgres.<ID>:<CONTRASEÑA>@aws-0-<REGIÓN>.pooler.supabase.com:5432/postgres?sslmode=require`.
2. **Bucket:** en el mismo proyecto, **Storage** → crear un bucket privado. En **Storage → S3 Connection** están el endpoint y la región, y ahí se genera la access key.
3. **Cola:** en Upstash, **Redis → Create Database**, región AWS us-west, plan Free y **eviction desactivado** (es una cola: si Redis borra claves al llenarse, se pierden escaneos). Copiar la URL TCP con TLS (`rediss://…`), no la REST.
4. **Migraciones:** desde `backend/`, con un entorno virtual y el `DATABASE_URL` del entorno nuevo. El `preDeployCommand` de Render solo existe en planes pagos, así que se corren a mano:

   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   $env:DATABASE_URL = "<session pooler del entorno>"
   .\.venv\Scripts\python.exe -m alembic current       # en una base nueva no muestra ninguna versión
   .\.venv\Scripts\python.exe -m alembic upgrade head
   Remove-Item Env:DATABASE_URL
   ```

   Si `alembic current` muestra una versión, la URL apunta a una base que ya existe: frenar y revisar que no sea la de producción. Las migraciones nuevas también se corren así contra cada entorno antes del deploy que las necesita.
5. **Servicios en Render:** como en la tabla de arriba, con sus variables.

## Secretos para cargar a mano en el panel

Qué es cada variable está explicado en [`backend/.env.example`](../backend/.env.example).

| Variable | API | Scan-worker | Notas |
|---|:-:|:-:|---|
| `DATABASE_URL` | ✓ | ✓ | Session pooler de Supabase del entorno. **La misma en la API y el worker del mismo entorno.** |
| `REDIS_URL` | ✓ | ✓ | Upstash del entorno (`rediss://…`). **La misma en la API y el worker del mismo entorno**: si staging usara la de producción, su worker procesaría los escaneos de producción. |
| `CLERK_ISSUER` | ✓ | | Compartido entre los dos entornos (ver arriba). |
| `CLERK_SECRET_KEY` | ✓ | | Compartido entre los dos entornos (`sk_test_…`). |
| `INTERNAL_WEBHOOK_SECRET` | ✓ | | En producción, el mismo valor que el secreto del webhook-worker de Cloudflare. Staging no recibe webhooks: lleva un valor aleatorio de 32 bytes en hexadecimal. |
| `R2_ENDPOINT`, `R2_REGION` | ✓ | ✓ | Endpoint S3 y región de Supabase Storage del proyecto del entorno. |
| `R2_BUCKET`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` | ✓ | ✓ | Bucket del entorno y sus credenciales. |
| `CF_ACCOUNT_ID`, `CF_KV_NAMESPACE_ID`, `CF_API_TOKEN` | | ✓ | Caché de OSV en Cloudflare KV. Compartida entre los dos entornos. |
| `GEMINI_API_KEY` | | ✓ | Triage con IA. Compartida entre los dos entornos. |

## Probar staging

1. Abrir `https://qubitor-api-staging.onrender.com/health` y el `/health` del scan-worker de staging. Si estaban dormidos, el primer pedido tarda alrededor de un minuto. El worker dormido no toma trabajos de la cola: despertarlo antes de escanear.
2. En `frontend/.env.local`: `VITE_API_URL=https://qubitor-api-staging.onrender.com` y la `VITE_CLERK_PUBLISHABLE_KEY` (`pk_test_…`). Correr `npm run dev`.
3. Iniciar sesión, conectar un repo público chico y escanearlo. En los logs de `qubitor-scan-worker-staging` se ven el clonado, los motores y el triage; el escaneo tiene que terminar en `completed`.
