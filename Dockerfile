FROM python:3.10-slim

WORKDIR /app

ENV TMP_DIR=/tmp/downloads

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY bot.py mega_folder.py .

ENV RUN_HEALTH_SERVER=1

EXPOSE 10000

CMD ["python", "bot.py"]
