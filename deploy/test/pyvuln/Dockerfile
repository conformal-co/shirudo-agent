FROM docker.io/library/python:3.12-slim
RUN pip install --no-cache-dir -q "pyjwt[crypto]==2.13.0" "urllib3==2.7.0"
ENV PYTHONPATH=/app
COPY check.py /app/check.py
CMD ["python", "/app/check.py"]
