FROM node:22-slim
WORKDIR /app
COPY package.json server.js ./
COPY public ./public
ENV DATA_DIR=/data PORT=3000 HOST=0.0.0.0
VOLUME /data
EXPOSE 3000
CMD ["node","--experimental-sqlite","--no-warnings","server.js"]
