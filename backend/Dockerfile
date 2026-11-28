# Coletor de contexto de incidente — servico stateless.
# Nao tem banco, nao tem migration, nao guarda nada entre reinicios: as sessoes SSH
# e as credenciais vivem so em memoria. Reiniciar o container = reconectar, e so.
FROM node:22-alpine

WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev

COPY src ./src
# shared/ nao entra: o servidor nao le o schema em runtime (so os testes leem).
# O contrato e a fonte de verdade pra quem CONSOME o bundle, nao pra quem produz.

ENV PORT=4000
EXPOSE 4000

# roda sem privilegio: o container so precisa abrir socket TCP de saida (SSH) e
# escutar HTTP. Nao toca no host.
USER node

CMD ["node", "src/server.js"]
