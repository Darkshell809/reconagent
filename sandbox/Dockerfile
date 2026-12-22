FROM debian:bookworm-slim

# Sandbox image for reconagent. The agent's shell + browser run *inside* a
# container built from this, never on the host.
ENV DEBIAN_FRONTEND=noninteractive
ENV GOBIN=/usr/local/bin
ENV PATH="/usr/local/bin:/root/go/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl wget ca-certificates git jq dnsutils iputils-ping \
        netcat-openbsd nmap whois openssl unzip \
        golang-go \
        python3 python3-pip python3-venv \
        sqlmap \
    && rm -rf /var/lib/apt/lists/*

# ---- Pinned tool versions (override at build: --build-arg NUCLEI_VERSION=...) -
ARG HTTPX_VERSION=v1.13.1
ARG NUCLEI_VERSION=v3.11.0
ARG SUBFINDER_VERSION=v2.17.0
ARG FFUF_VERSION=v2.3.0
ARG PLAYWRIGHT_VERSION=1.49.0

# ---- ProjectDiscovery tooling + ffuf (Go), pinned for reproducible builds ----
RUN go install -v github.com/projectdiscovery/httpx/cmd/httpx@${HTTPX_VERSION}          && \
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@${NUCLEI_VERSION}    && \
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION} && \
    go install -v github.com/ffuf/ffuf/v2@${FFUF_VERSION}                               && \
    cp /root/go/bin/* /usr/local/bin/ 2>/dev/null || true

# Pull nuclei templates at build time so runs don't stall on first use
RUN nuclei -update-templates -silent || true

# ---- Playwright + Chromium for dynamic web testing -------------------------
RUN pip3 install --no-cache-dir --break-system-packages playwright==${PLAYWRIGHT_VERSION} && \
    playwright install --with-deps chromium

# A small, common wordlist for ffuf (swap for SecLists in a real build)
RUN mkdir -p /wordlists && \
    curl -sSL https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt \
        -o /wordlists/common.txt || echo "admin\nlogin\napi\nrobots.txt\n.git" > /wordlists/common.txt

# Playwright driver script invoked by the browser_action tool
COPY browser_driver.py /opt/browser_driver.py

WORKDIR /work
CMD ["sleep", "infinity"]
