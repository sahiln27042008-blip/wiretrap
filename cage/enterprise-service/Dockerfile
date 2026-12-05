FROM node:22-alpine AS builder
RUN apk add --no-cache gcc musl-dev
COPY shim/clockskew.c /tmp/clockskew.c
RUN gcc -shared -fPIC -O2 /tmp/clockskew.c -o /tmp/clockskew.so -ldl

FROM node:22-alpine
COPY --from=builder /tmp/clockskew.so /usr/local/lib/clockskew.so
WORKDIR /app
COPY cage/enterprise-service/package.json ./
RUN npm install --omit=dev
COPY cage/enterprise-service/server.js ./
CMD ["node", "server.js"]
