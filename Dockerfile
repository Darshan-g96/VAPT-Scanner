# VAPT Scanner Docker Image
# Usage: docker build -t vapt-scanner .
#        docker run --rm vapt-scanner --target https://example.com --profile full --output /reports/report.html

FROM python:3.11-slim

# Install system dependencies for Nuclei and Playwright (if needed)
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    wget \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN useradd -m -u 1000 scanner
WORKDIR /app

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy scanner code
COPY scan.py .
COPY scanner/ ./scanner/
COPY templates/ ./templates/
COPY profiles/ ./profiles/

# Create vendor directory for Nuclei binary
RUN mkdir -p /app/vendor/nuclei && chown -R scanner:scanner /app

# Switch to non-root user
USER scanner

# Pre-download Nuclei binary (speeds up first scan; optional if offline)
ENV PYTHONUNBUFFERED=1
RUN python -c "
import sys
sys.path.insert(0, '.')
from scanner.engine.nuclei_wrapper import get_nuclei_path
get_nuclei_path()
" 2>/dev/null || true

# Default entrypoint
ENTRYPOINT ["python", "scan.py"]

# Default command shows help
CMD ["--help"]