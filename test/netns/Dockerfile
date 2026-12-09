# The integration stack's netns job: the gateway's Envoy image plus iproute2 and the netnsecho fixture.
# run.sh builds it after the stack's images, from them.
ARG ENVOY_IMAGE
ARG FIXTURES_IMAGE
FROM ${FIXTURES_IMAGE} AS fixtures

FROM ${ENVOY_IMAGE}
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=fixtures /usr/bin/netnsecho /usr/bin/netnsecho
COPY setup.sh control.sh control.yaml /etc/netns/
