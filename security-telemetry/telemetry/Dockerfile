FROM node:24-alpine
WORKDIR /app
COPY --chmod=0444 collector.js alerts.js demo.js evaluate.js ship-jsonl.js labeled-cases.json ./
CMD ["node", "collector.js"]
