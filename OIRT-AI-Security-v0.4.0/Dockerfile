FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY ai_audit.py importers.py oirt.py dashboard.py keygen.py catalog.json LICENSE ./
USER 65532:65532
ENTRYPOINT ["python", "/app/ai_audit.py"]
CMD ["--help"]
