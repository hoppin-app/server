FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /opt/hoppin
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY bootstrap.py apns.py hoppin_admin.py docker_entrypoint.py ./

USER 10001:10001
CMD ["python", "docker_entrypoint.py"]
