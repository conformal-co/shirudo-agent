FROM node:20-slim
WORKDIR /usr/src/app
COPY package.json server.js ./
RUN npm install --omit=dev --no-audit --no-fund
CMD ["node", "server.js"]
