# naclab/node: switch, router, servers, secops and endpoints. Everything except the RADIUS servers.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      iproute2 iputils-ping nftables curl ca-certificates tcpdump procps openssl \
      python3 python3-venv wpasupplicant eapoltest udhcpc dnsmasq-base \
 && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/nac
COPY pyproject.toml README.md /src/
COPY nac /src/nac
RUN /opt/nac/bin/pip install --no-cache-dir /src && rm -rf /src
ENV PATH=/opt/nac/bin:$PATH
