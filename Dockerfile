FROM python:3.11-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY . .
RUN pip install --no-cache-dir -r requirements-platform.txt
EXPOSE 8501 8000
CMD ["streamlit","run","app.py","--server.address=0.0.0.0","--server.port=8501"]
