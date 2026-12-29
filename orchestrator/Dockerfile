FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

ARG PIP_INDEX=https://pypi.tuna.tsinghua.edu.cn/simple
COPY orchestrator/requirements.txt ./requirements.txt
RUN pip install -i "${PIP_INDEX}" -r requirements.txt

COPY app/ ./app/

EXPOSE 12161
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "12161"]
