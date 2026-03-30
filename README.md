# 📡 OPSEC Demo — Operational Deployment Guide

Guia para provisionar um novo ambiente funcional da aplicação a partir do repositório.

## 🎯 Visão geral

Esta aplicação realiza:

- Coleta de fingerprint de navegador (device_hash, fp_hash)
- Captura de eventos de navegação (page_events)
- Interceptação de tráfego TLS (JA3, JA3S, SNI) via Suricata
- Correlação entre identidade lógica (browser) e padrão de rede
- Visualização via dashboard web

## 🧱 Arquitetura

Componentes:
```
App (Node.js)
API (/collect, /devices, /correlations)
Views (EJS)
Banco SQLite
Suricata
Inspeção de tráfego TLS
Geração de logs (eve.json)
Ingestor
Parse do eve.json
Persistência de eventos TLS
Caddy
Reverse proxy
TLS automático (Let's Encrypt)
```
## ⚙️ Requisitos do ambiente
- Sistema operacional Linux (Ubuntu recomendado)
- Root ou sudo
- Dependências
- Docker
- Docker Compose

Instalação rápida:
```
sudo apt update
sudo apt install -y docker.io docker-compose
sudo systemctl enable docker
sudo systemctl start docker
```
Rede
- Portas abertas:
- 80/tcp
- 443/tcp
- Interface de rede ativa (ex: eth0, ens3)

Descobrir interface:
```
ip a
```
## 🌐 DNS e domínio

A aplicação espera um domínio público.

Você deve configurar:

- Um domínio apontando para o servidor (A record)

Exemplo:
```
SEU_DOMINIO → IP_DO_SERVIDOR
```
## 📥 Deploy
1. Clonar repositório
```
git clone https://github.com/V1n1v131r4/opsec-demo.git
cd opsec-demo
```
2. Ajustar configuração

## 🔧 Interface de rede (CRÍTICO)

Editar docker-compose.yml:
```
environment:
  IFACE: eth0
```
Substituir pelo nome correto da interface do host.

## 🔧 Domínio

Editar:
```
docker-compose.yml
Caddyfile
```
Substituir:
```
talk.hawkinfosec.com
cdn.hawkinfosec.com
```
por:
```
SEU_DOMINIO
```
## 🚀 Subir ambiente
```
docker compose up -d --build
```
## 🔍 Validação inicial

1. Containers ativos
```
docker ps
```
Esperado:
```
caddy
app
suricata
ingestor
```
2. App respondendo
```
curl http://localhost:3000
```
3. Acesso externo

Abrir no navegador:
```
http://SEU_DOMINIO
```
## 🧪 Teste funcional

1. Coleta de fingerprint

Acessar a página principal.

Validar:
```
sqlite3 opsec_demo.db "select * from page_events order by id desc limit 5;"
```
2. Captura de JA3

Gerar tráfego HTTPS (abrir qualquer site via navegador no servidor ou cliente).

Verificar:
```
tail -f suricata-logs/eve.json | grep ja3
```
3. Ingestão de eventos TLS
```
sqlite3 opsec_demo.db "select * from tls_events order by id desc limit 5;"
```
4. Dashboard

Acessar:
```
http://SEU_DOMINIO/dashboard
```
## 🧠 Funcionamento interno (resumo)

Fluxo:

- Usuário acessa página → JS coleta fingerprint
- POST /collect → grava page_events
- Suricata captura handshake TLS → gera eve.json
- Ingestor processa logs → grava tls_events

Backend correlaciona:
- IP
- tempo
- fingerprint
- JA3/JA3S

## ⚠️ Pontos críticos
- Suricata depende do host
- Usa network_mode: host
- Requer:
  - NET_ADMIN
  - NET_RAW
  - Interface incorreta = sem dados

Se IFACE estiver errado:

- Não haverá JA3
- eve.json ficará vazio
- Docker Desktop (Mac/Windows)

Pode NÃO funcionar corretamente devido a:

- ausência de network host real
- limitação de captura de interface

## 🧩 Estrutura de dados
```
page_events
ip
user-agent
device_hash
fp_hash
fingerprint (json)
tls_events
ja3
ja3s
sni
timestamp
```
## 🛠️ Troubleshooting

App não responde
```
docker logs opsec-demo-app-1
```
Suricata não captura

Verificar:
```
docker logs opsec-demo-suricata-1
```
E:
```
ip a
```
Ingestor não grava dados
```
docker logs opsec-demo-ingestor-1
```
Sem JA3
- Verifique interface
- Verifique tráfego HTTPS
- Verifique permissões do container

## 📌 Considerações
- Projeto é uma demo funcional, não produção
- SQLite é local (não distribuído)
- Não há autenticação
- Não há controle de acesso

## ✅ Resultado esperado

Após deploy correto, o ambiente permite:

- Identificar dispositivos via fingerprint
- Correlacionar múltiplas sessões
- Associar fingerprint a padrões TLS (JA3)
- Visualizar comportamento via dashboard
