FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --uid 10001 --create-home app
COPY zero_trust ./zero_trust
COPY datasets ./datasets
USER 10001:10001
CMD ["python", "-m", "zero_trust.serve"]
