FROM python:3.13-slim
COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src src
RUN uv sync --locked --no-dev --no-editable --extra server --no-cache
USER nobody
EXPOSE 8000
CMD ["/app/.venv/bin/gunicorn", "--bind=0.0.0.0:8000", "--no-control-socket", "--workers=2", "--threads=8", "--worker-tmp-dir=/dev/shm", "--access-logfile=-", "honeytoken.server:create_app()"]
