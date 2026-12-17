FROM python:3.12-slim
RUN pip install --no-cache-dir flask==2.2.0 werkzeug==2.2.3 requests==2.28.0 numpy==1.26.4 pyyaml==6.0.1 urllib3==1.26.5 \
 && python -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir django==4.2.0
COPY app.py /app/app.py
WORKDIR /app
CMD ["python", "/app/app.py"]
