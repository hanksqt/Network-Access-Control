# naclab/radius: FreeRADIUS 3.2.5 from Ubuntu 24.04, BlastRADIUS defaults hardened (W37).
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      freeradius freeradius-utils openssl iproute2 iputils-ping procps ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# 3.2.5 ships both as "auto". Require Message-Authenticator from every client and refuse
# Proxy-State without it; fail the build if the lines aren't there to change.
RUN sed -i -E 's/^([[:space:]]*require_message_authenticator[[:space:]]*=[[:space:]]*)auto[[:space:]]*$/\1yes/; s/^([[:space:]]*limit_proxy_state[[:space:]]*=[[:space:]]*)auto[[:space:]]*$/\1yes/' \
      /etc/freeradius/3.0/radiusd.conf \
 && grep -Eq '^[[:space:]]*require_message_authenticator[[:space:]]*=[[:space:]]*yes[[:space:]]*$' /etc/freeradius/3.0/radiusd.conf \
 && grep -Eq '^[[:space:]]*limit_proxy_state[[:space:]]*=[[:space:]]*yes[[:space:]]*$' /etc/freeradius/3.0/radiusd.conf \
 && ! grep -Eq '^[[:space:]]*(require_message_authenticator|limit_proxy_state)[[:space:]]*=[[:space:]]*(auto|no)' /etc/freeradius/3.0/radiusd.conf \
 && freeradius -v | head -1
