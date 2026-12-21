FROM node:24-slim

WORKDIR /app
COPY package.json ./
COPY bin/ ./bin/

USER node
ENTRYPOINT ["node", "bin/proofgate-mcp.js"]
