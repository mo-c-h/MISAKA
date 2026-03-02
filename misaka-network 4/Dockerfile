FROM node:20-alpine

WORKDIR /app

COPY package*.json ./
RUN npm install

COPY . .

EXPOSE 4001-4004
EXPOSE 3001-3004

CMD ["npx", "ts-node", "src/cli/index.ts"]
