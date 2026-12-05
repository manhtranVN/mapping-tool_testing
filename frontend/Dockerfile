# ════════════════════════════════════════════════
# STAGE 1: Cài dependencies
# Mục đích: chỉ cài node_modules, tách riêng để Docker cache lại
# ════════════════════════════════════════════════
FROM node:20-alpine AS deps

WORKDIR /app

COPY frontend/package*.json ./
RUN npm ci


# ════════════════════════════════════════════════
# STAGE 2: Build ứng dụng
# Mục đích: compile source code → tạo ra thư mục .next/
# Stage này sẽ bị XÓA sau khi build xong, không có trong image cuối
# ════════════════════════════════════════════════
FROM node:20-alpine AS builder

WORKDIR /app
ARG NEXT_PUBLIC_API_BASE=http://backend:5000
ENV NEXT_PUBLIC_API_BASE=$NEXT_PUBLIC_API_BASE

# Lấy node_modules đã cài từ stage 1
COPY --from=deps /app/node_modules ./node_modules
COPY frontend/ ./
RUN npm run build


# ════════════════════════════════════════════════
# STAGE 3: Chạy ứng dụng (image cuối cùng)
# Mục đích: chỉ chứa thứ cần thiết để CHẠY, không có source code gốc
# → Image nhẹ hơn, bảo mật hơn (không lộ code .tsx .ts)
# ════════════════════════════════════════════════
FROM node:20-alpine AS runner

WORKDIR /app

ENV NODE_ENV=production

# Chỉ lấy những thứ cần thiết từ stage 2, bỏ lại source code gốc
COPY --from=builder /app/.next ./.next         
COPY --from=builder /app/public ./public      
COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/node_modules ./node_modules

EXPOSE 3000

CMD ["npm", "run", "start", "--", "-H", "0.0.0.0", "-p", "3000"]
