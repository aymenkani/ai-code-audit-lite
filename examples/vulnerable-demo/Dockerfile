FROM node:22-alpine
ARG DATABASE_URL
COPY .env .env
WORKDIR /app
COPY . .
CMD ["node", "server.js"]
