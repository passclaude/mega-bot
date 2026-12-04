FROM python:3.10-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY bot.py mega_folder.py .
ENV TEMP_DIR=/tmp/downloads
ENV RUN_HEALTH_SERVER=1
EXPOSE 7860
CMD ["python", "bot.py"]
