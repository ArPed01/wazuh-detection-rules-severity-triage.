# 🛡️ Triagem de Severidade e Leitura de Regras de Detecção no Wazuh SIEM

[![English Version](https://img.shields.io/badge/Language-English-blue.svg)](README.en.md)
![SIEM](https://img.shields.io/badge/SIEM-Wazuh-00a9e0.svg)
![Role](https://img.shields.io/badge/SOC-Analyst-critical.svg)
![Focus](https://img.shields.io/badge/Focus-Incident%20Triage-success.svg)

**Laboratório Prático:** Lab 03-C — Lendo Regras de Detecção (CAJSOC / Acadi-TI)  
**Cenário Corporativo:** CorpBrasil S.A.  
**Ferramentas:** Wazuh SIEM (`Threat Hunting` / `wazuh-alerts-*`), Integração VirusTotal  

---

## 🎯 Objetivo do Projeto
Demonstrar na prática a metodologia de **triagem de alertas críticos (`rule.level: 15`)** em um ambiente corporativo monitorado pelo **Wazuh SIEM**. O estudo abrange a leitura de regras de detecção, extração de Indicadores de Comprometimento (IoCs), validação com inteligência de ameaças (VirusTotal) e tomada de decisão para priorização de resposta a incidentes com foco no impacto ao negócio.

---

## 📊 Visão Geral do Monitoramento (Dashboard)
Durante a análise da janela de 24 horas no módulo **Threat Hunting** do Wazuh, o ambiente apresentou o seguinte panorama de segurança:

* **Total de Eventos Registrados:** `412`
* **Alertas de Alta Severidade (`rule.level >= 12`):** `77`
* **Falhas / Sucessos de Autenticação:** `36` / `25`
* **Alertas de Severidade Máxima (`rule.level: 15`):** `3`

---

## 🔍 Alertas Críticos Identificados (`rule.level: 15`)

Ordenando os eventos pela criticidade máxima (`rule.level: 15`), foram isolados **3 alertas críticos** ocorridos entre `20:19:35` e `20:27:35`:

| Timestamp | Rule ID | Level | Host Afetado | Artefato / Caminho (IoC) | Detecção e Enriquecimento |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `20:27:35` | **87105** | `15` | `CORP-WEB-01` | `/tmp/cache/libssl.so.1` | VirusTotal (`58/65` motores): `Linux.Rootkit.Umbreon` |
| `20:20:35` | **87105** | `15` | `CORP-WS-JSILVA` | `C:\Users\joao.silva\Downloads\invoice.exe` | VirusTotal (`65/71` motores): `WannaCry Ransomware` |
| `20:19:35` | **8000** | `15` | `CORP-WS-JSILVA` | Processo / Disco | `Ransomware behavior detected: mass file encryption in progress` |

---

## 🧠 Análise Técnica e Priorização de Incidentes

> **Desafio de Triagem:** *Dos 3 alertas críticos identificados, qual deve ser priorizado para investigação e contenção imediata? Justifique considerando o tipo de evento, o host afetado e o potencial impacto para a CorpBrasil S.A.*

### ✅ Decisão e Justificativa SOC

Embora todos os três alertas compartilhem a pontuação máxima de severidade (`rule.level: 15`), a priorização em um SOC deve desempatar incidentes simultâneos avaliando a **velocidade de destruição**, o **risco de propagação lateral** e a **criticidade do ativo**:

### 1. Prioridade 1 (Contenção Imediata) — Alertas `8000` e `87105` no host `CORP-WS-JSILVA`
* **Tipo de Evento:** Comportamento ativo de ransomware (*mass file encryption in progress* — Regra `8000`), correlacionado à detecção do binário `invoice.exe` identificado como `WannaCry Ransomware` por `65/71` motores no VirusTotal (Regra `87105`).
* **Host Afetado:** Estação de trabalho corporativa (`CORP-WS-JSILVA`).
* **Potencial Impacto:** Impacto **imediato, destrutivo e expansivo**. Além de estar cifrando dados corporativos em tempo real, o *WannaCry* possui mecanismo de *worm* (exploração SMBv1 / EternalBlue), o que permite a propagação automática para outras estações e servidores internos da CorpBrasil S.A.
* **Ação de Resposta (Playbook):** **Isolar imediatamente o host `CORP-WS-JSILVA` da rede (quarentena)** antes de iniciar a investigação forense, estancando a propagação lateral e a perda de arquivos.

### 2. Prioridade 2 (Sequencial Imediata) — Alerta `87105` no host `CORP-WEB-01`
* **Tipo de Evento:** Detecção de biblioteca maliciosa em ambiente Linux (`/tmp/cache/libssl.so.1`), classificada por `58/65` motores no VirusTotal como `Linux.Rootkit.Umbreon` (Regra `87105`).
* **Host Afetado:** Servidor Web (`CORP-WEB-01`), ativo crítico de infraestrutura que sustenta serviços web da organização.
* **Potencial Impacto:** Um rootkit realiza *hooking* em chamadas de sistema para ocultar processos, arquivos e conexões de rede, concedendo controle privilegiado (`root`) e persistência furtiva ao invasor. Embora não esteja destruindo dados em massa neste instante, compromete integralmente a confiabilidade do servidor e exige coleta forense e reconstrução limpa (*rebuild*) logo após conter o ransomware.

---

## 📸 Evidências da Investigação no Wazuh

### 1. Dashboard Threat Hunting (Visão Geral — 412 eventos / 77 alertas >= 12)
![Dashboard Wazuh](images/01-dashboard-threat-hunting.png)

### 2. Listagem de Eventos de Alta Severidade (`rule.level >= 12` — 77 hits)
![Eventos Severidade 12+](images/02-events-level-12-plus.png)

### 3. Isolamento dos Alertas de Severidade Máxima (`rule.level: 15` — 3 hits)
![Alertas Nível 15](images/03-events-level-15.png)

### 4. Document Details — Rule `87105` (`CORP-WEB-01` | `Linux.Rootkit.Umbreon`)
![Detalhes Rootkit Umbreon](images/04-details-87105-umbreon.png)

### 5. Document Details — Rule `87105` (`CORP-WS-JSILVA` | `WannaCry Ransomware`)
![Detalhes WannaCry](images/05-details-87105-wannacry.png)

### 6. Document Details — Rule `8000` (`CORP-WS-JSILVA` | Criptografia em Massa Ativa)
![Detalhes Rule 8000](images/06-details-8000-encryption.png)

---

## 🛠️ Competências Demonstradas
* Navegação e filtragem de eventos no **Wazuh SIEM (Threat Hunting)**.
* Correlação de alertas baseados em assinatura (`syscheck` + `virustotal`) com alertas comportamentais (`ransomware`).
* Extração e validação de IoCs (caminhos de arquivos, hashes e detecções multi-engine).
* Triagem e priorização de resposta a incidentes baseada em risco e impacto operacional.
