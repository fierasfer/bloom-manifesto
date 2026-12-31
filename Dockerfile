FROM node:24-bookworm-slim
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev && mkdir /app/data && chown node:node /app/data
COPY src/ ./src/
USER node
ENV DATA_DIR=/app/data
CMD ["node","src/bot.ts"]
