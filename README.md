<div align="center">

# 🛡️ Wazuh en Windows

### Despliegue con Docker, control de permisos y monitorización de integridad (FIM)

**Práctica guiada · Análisis forense informático · Liceo La Paz (A Coruña)**

![Wazuh](https://img.shields.io/badge/Wazuh-4.14.11-1f6feb?style=for-the-badge)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-11_Pro-0078D4?style=for-the-badge&logo=windows11&logoColor=white)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1-5391FE?style=for-the-badge&logo=powershell&logoColor=white)

![Estado](https://img.shields.io/badge/estado-completada-2ea043?style=flat-square)
![FIM](https://img.shields.io/badge/FIM-realtime-8250df?style=flat-square)
![Huellas](https://img.shields.io/badge/SHA--256-verificado-2ea043?style=flat-square)

📄 **[Informe completo en PDF](Practica_Wazuh_Windows_Evidencias_Julio_Valcarcel.pdf)** · 🖼️ **[Capturas](capturas/)** · 🧾 **[Evidencias](evidencias/)** · ⚙️ **[Script](script/practica_wazuh.ps1)**

</div>

---

## 📑 Índice

- [Objetivo](#-objetivo)
- [Arquitectura](#-arquitectura)
- [Qué se hizo](#-qué-se-hizo)
- [Resultado: el cambio detectado](#-resultado-el-cambio-detectado)
- [Capturas](#-capturas)
- [Lo que la alerta demuestra y lo que no](#-lo-que-la-alerta-demuestra-y-lo-que-no)
- [Incidencias](#-incidencias)
- [Reproducirlo](#-reproducirlo)
- [Estructura](#-estructura)

---

## 🎯 Objetivo

El objetivo es montar un **SIEM Wazuh** en local sobre Windows 11, conectar el propio equipo como agente y demostrar, con **huellas SHA-256 calculadas por separado**, que Wazuh detecta y documenta la modificación de un archivo vigilado. Todo queda registrado en una ficha de actuaciones que da trazabilidad al ejercicio.

## 🏗️ Arquitectura

```mermaid
flowchart LR
    A["🖥️ Agente Windows<br/>WazuhSvc · Windows-Practica"] -- "1514 / 1515<br/>127.0.0.1" --> M["wazuh.manager<br/>análisis y reglas"]
    M --> I[("wazuh.indexer<br/>almacenamiento")]
    D["wazuh.dashboard<br/>panel web"] --> I
    D --> M
    U["🌐 Navegador"] -- "https://127.0.0.1:8443" --> D
    subgraph Docker["🐳 Docker Desktop · red interna"]
        M
        I
        D
    end
```

| Componente | Imagen | Exposición en el host |
|:--|:--|:--|
| Servidor | `wazuh/wazuh-manager:4.14.11` | `127.0.0.1:1514` · `127.0.0.1:1515` |
| Indexador | `wazuh/wazuh-indexer:4.14.11` | 🔒 No publicado |
| Panel | `wazuh/wazuh-dashboard:4.14.11` | `127.0.0.1:8443 → 5601` |
| Agente | `wazuh-agent-4.14.11-1.msi` | Servicio `WazuhSvc` |

> [!NOTE]
> Todo es accesible **solo desde el propio equipo**. Del `docker-compose.yml` oficial se retiraron las publicaciones de `514/udp`, `55000` (API) y `9200` (indexador).

## ✅ Qué se hizo

| # | Fase | Resultado |
|:-:|:--|:--|
| 1 | **Despliegue single-node** desde el ZIP oficial, con certificado del panel emitido para `127.0.0.1` | 3 contenedores Up |
| 2 | **Cambio de credenciales** de `admin`, `kibanaserver` y `wazuh-wui`, con `hash.sh` y `securityadmin.sh` | Contraseña antigua: `401` · nueva: `200` |
| 3 | **Usuario `lector`** con rol `consulta_practica` y mapping `lector_practica → readonly` | Lee: `200` · Administra: `403` |
| 4 | **Agente Windows** con firma Authenticode verificada e instalación silenciosa | `Windows-Practica` · ID 001 · Active |
| 5 | **Threat Hunting**: filtros por agente y por `rule.level`, con conversión entre UTC y hora local | Evento analizado campo a campo |
| 6 | **FIM en tiempo real** sobre `C:\WazuhLab\Vigilada` | Alertas 554 (alta) y 550 (modificación) |
| 7 | **Detener y reanudar** conservando los volúmenes | Eventos conservados (866 → 869) |

<details>
<summary><b>🔐 Permisos del usuario <code>lector</code></b></summary>

<br>

| Capa | Configuración |
|:--|:--|
| Indexador · rol `consulta_practica` | `cluster_composite_ops_ro` · índice `*` con `read` · `global_tenant` de solo lectura |
| API de Wazuh · roles mapping | `lector_practica` → `readonly` |
| Panel | `run_as: true` en `wazuh.yml` |

En el panel, **Deploy new agent** aparece desactivado para `lector` y activo para `admin`.

</details>

<details>
<summary><b>📦 Verificación del instalador del agente</b></summary>

<br>

```text
Firma:     Valid
Firmante:  CN="Wazuh, Inc", O="Wazuh, Inc", L=Campbell, S=California, C=US
SHA-256:   6927D6579A87C8AD2DE09DEC99BFBFB233271260BC670FBA6199555313EBBB4B
```

</details>

<details>
<summary><b>👁️ Configuración de FIM</b></summary>

<br>

Dentro del bloque `<syscheck>` de `ossec.conf`:

```xml
<directories check_all="yes" realtime="yes">C:\WazuhLab\Vigilada</directories>
```

</details>

## 🔎 Resultado: el cambio detectado

Se creó `prueba.txt` con el texto «Version inicial» y después se le añadió la línea «Cambio autorizado para la practica».

| Origen | SHA-256 | |
|:--|:--|:-:|
| `Get-FileHash` · antes | `9b3494c58f85a09e22f242500396f390832e39de53fd617ea8efe1523b1b9668` | |
| Alerta 550 · `syscheck.sha256_before` | `9b3494c58f85a09e22f242500396f390832e39de53fd617ea8efe1523b1b9668` | ✅ |
| `Get-FileHash` · después | `7651bd9fe826079a8e8d20af19da6a54c12565dd6bb68c319b9441450ef9109a` | |
| Alerta 550 · `syscheck.sha256_after` | `7651bd9fe826079a8e8d20af19da6a54c12565dd6bb68c319b9441450ef9109a` | ✅ |

| Regla | Nivel | Descripción | Detalle |
|:-:|:-:|:--|:--|
| **554** | 5 | File added to the system. | `syscheck.event: added` |
| **550** | 7 | Integrity checksum changed. | `modified` · `realtime` · 20 → 56 bytes |

<p align="center">
  <img src="capturas/09_detalle_550_syscheck.png" width="90%" alt="Detalle de la alerta 550">
  <br><sub>Detalle de la alerta 550 en el panel: ruta, modo y huellas antes y después</sub>
</p>

## 🖼️ Capturas

Son capturas reales del laboratorio, sin contraseñas ni claves.

<table>
  <tr>
    <td width="50%"><img src="capturas/01_contenedores_servicio_agente.png" alt="Contenedores, servicio y agente"><br><sub><b>Contenedores, <code>WazuhSvc</code> y agente activo</b></sub></td>
    <td width="50%"><img src="capturas/02_panel_admin_overview.jpg" alt="Panel con admin"><br><sub><b>Panel con la sesión de <code>admin</code></b></sub></td>
  </tr>
  <tr>
    <td><img src="capturas/03_agente_activo_admin.jpg" alt="Agente activo, admin"><br><sub><b>Agente activo · admin:</b> Deploy new agent habilitado</sub></td>
    <td><img src="capturas/05_lector_deploy_desactivado.png" alt="Agente activo, lector"><br><sub><b>Agente activo · lector:</b> Deploy new agent desactivado</sub></td>
  </tr>
  <tr>
    <td><img src="capturas/04_lector_overview.png" alt="Panel con lector"><br><sub><b>Sesión de <code>lector</code></b>: consulta sin administración</sub></td>
    <td><img src="capturas/07_lector_eventos_550.png" alt="Eventos 550"><br><sub><b>Threat Hunting:</b> <code>rule.id: "550"</code> consultado como lector</sub></td>
  </tr>
</table>

## ⚖️ Lo que la alerta demuestra y lo que no

> [!IMPORTANT]
> La alerta demuestra que **el contenido del archivo cambió** y **cuándo** ocurrió. **No identifica quién** lo hizo ni con qué intención.

Durante la práctica apareció una alerta 550 que no corresponde a ninguna actuación registrada, y sirve de ejemplo: Wazuh sabe que hubo un cambio, pero no puede atribuirlo. Una huella aislada no demuestra autoría, autenticidad ni validez judicial. Para eso hacen falta un registro de actuaciones y una cadena de custodia.

## 🧯 Incidencias

| Problema | Causa | Solución |
|:--|:--|:--|
| `docker compose pull` se quedaba parado | La consola estaba en modo «Seleccionar» por un clic y congelaba el proceso | Se descargó la imagen desde Docker Desktop y se comprobaron las 4 en local |
| La primera búsqueda de la alerta 550 no devolvió nada | La alerta sí existía; falló la búsqueda automática | Se confirmó en el panel y se repitió el ciclo para documentarlo |
| `Stop-Service WazuhSvc` devolvió error | El servicio no llegó a detenerse | Se repitió la detención verificando el estado `Stopped` |

## 🚀 Reproducirlo

**Requisitos:** Windows 10/11, Docker Desktop con contenedores Linux (al menos 8 GB de RAM) y PowerShell **como administrador**.

Las contraseñas se pasan por variables de entorno y **nunca se guardan en el script**:

```powershell
$env:WZ_PW_ADMIN  = '<contraseña admin>'
$env:WZ_PW_KIBANA = '<contraseña kibanaserver>'
$env:WZ_PW_API    = '<contraseña wazuh-wui>'
$env:WZ_PW_LECTOR = '<contraseña lector>'
powershell -ExecutionPolicy Bypass -File .\script\practica_wazuh.ps1
```

> [!TIP]
> El script es **reanudable**: guarda el progreso en `C:\WazuhLab\.estado` y, si se interrumpe, al relanzarlo continúa por la fase pendiente. Usa contraseñas de 16 o más caracteres y evita `$` y las comillas.

> [!WARNING]
> **No hagas clic dentro de la consola** mientras se ejecuta: el modo «Seleccionar» de Windows congela el proceso. Es un laboratorio local; no expongas estos puertos fuera de `127.0.0.1`.

## 📂 Estructura

```text
📦 practica-wazuh-windows
 ┣ 📄 Practica_Wazuh_Windows_Evidencias_Julio_Valcarcel.pdf   Informe con ficha, capturas y conclusiones
 ┣ 🖼️ capturas/      Contenedores, panel, agente, lector, eventos y alerta 550
 ┣ 🧾 evidencias/    Ficha (CSV), huellas, alertas en JSON, comprobaciones y registro completo
 ┗ ⚙️ script/
    ┗ practica_wazuh.ps1   Automatización completa de la práctica
```

---

<div align="center">

**Julio Valcárcel** · Estudiante del máster en Ciberseguridad

[![GitHub](https://img.shields.io/badge/GitHub-juliovalcarceee-181717?style=flat-square&logo=github)](https://github.com/juliovalcarceee)

</div>
