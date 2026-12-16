FROM python:3.14-slim
WORKDIR /srv
COPY requirements.txt ./requirements-agents.txt
COPY app/backend/requirements.txt ./requirements-api.txt
RUN pip install --no-cache-dir -r requirements-agents.txt \
 && pip install --no-cache-dir -r requirements-api.txt
COPY . .
WORKDIR /srv/app/backend
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]