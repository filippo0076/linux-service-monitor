FROM python:3.12-slim

RUN useradd --create-home --shell /usr/sbin/nologin monitor
WORKDIR /app

COPY monitor.py sample_auth.log ./
USER monitor

ENTRYPOINT ["python", "monitor.py"]
CMD ["--auth-log", "sample_auth.log", "--json"]
