# 純靜態頁面（index.html／admin.html），打包成獨立 image 推到 GHCR，讓
# Metis 那邊只拉 image 就能跑起前端戰況板，不用 clone 這個 repo 的原始碼
# ——跟後端 collector image（repo 根目錄的 Dockerfile）分開發布，因為這個
# repo 自己的 docker-compose.yml 是用 bind mount 本地檔案系統跑 nginx，
# Metis 端沒有這份原始碼可以掛。
FROM nginx:1.27-alpine
COPY . /usr/share/nginx/html
EXPOSE 80
