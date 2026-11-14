# Pass an immutable python:3.14-slim repository digest; no package installation.
ARG BASE
FROM ${BASE}
USER 65532:65532
WORKDIR /scratch
ENTRYPOINT ["python3", "-I", "-c"]
