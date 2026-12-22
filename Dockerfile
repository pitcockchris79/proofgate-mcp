FROM node:24-slim

WORKDIR /app
COPY package.json ./
COPY bin/ ./bin/
COPY src/ ./src/

USER node
ENTRYPOINT ["node", "bin/proofgate-mcp.js"]
