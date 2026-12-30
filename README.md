# linux-service-monitor

Zero-dependency Python 3 diagnostic script for checking TCP endpoint availability, local disk usage thresholds, and repeated failed SSH login attempts in `auth.log`. Packaged with a minimal non-root `Dockerfile`.

## Usage

```bash
python monitor.py --tcp 127.0.0.1:22 --auth-log sample_auth.log
```

JSON output mode (for cron jobs or log pipelines):

```bash
python monitor.py --auth-log sample_auth.log --json
```

Example JSON output:

```json
{
  "tcp_probes": [],
  "disk": {
    "path": "/app",
    "used_percent": 42.1,
    "free_gb": 58.4,
    "warning": false
  },
  "flagged_ssh_ips": {
    "203.0.113.45": 4
  }
}
```

## Docker (Non-Root Execution)

```bash
docker build -t linux-service-monitor .
docker run --rm linux-service-monitor
```

## Run Unit Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT
