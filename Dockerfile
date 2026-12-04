# gha-token-broker image — built by this repo's ARC CI (publish job,
# main pushes only), deployed by digest through ArgoCD. Dependency
# policy and threat model: see README.md.

FROM registry.access.redhat.com/ubi9/python-312@sha256:54fc29ab4bb45392a483adb2483cb50698ed24781d06770f639f17b17626e976

USER root
# The security-critical dependency comes from Red Hat: version-pinned
# (matching the dev lock) with the release left open, so RH security
# errata flow in on rebuild. A rebase to a new upstream version is a
# deliberate three-place bump: here, requirements-dev.in, and a
# re-run of scripts/refresh-hashes.py.
RUN dnf -y install python3.12-cryptography-41.0.7 && dnf clean all

# Everything else: the committed lock, verified byte-for-byte by the
# base image's own pip. The venv sees the RPM layer.
COPY requirements.txt /tmp/
RUN python3 -m venv --system-site-packages /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt

WORKDIR /opt/app
COPY app ./app
# Restore the base image's non-root default after the root install
# phase (OpenShift assigns an arbitrary uid at admission regardless).
USER 1001

EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["python3", "-c", "import urllib.request,ssl;urllib.request.urlopen('https://localhost:8443/healthz',context=ssl._create_unverified_context())"]

# TLS: the OpenShift service serving cert (config/base/service.yaml).
CMD ["/opt/venv/bin/gunicorn", "--bind", "0.0.0.0:8443", \
     "--certfile", "/etc/tls/tls.crt", "--keyfile", "/etc/tls/tls.key", \
     "--workers", "2", "--threads", "4", \
     "--access-logfile", "-", "--error-logfile", "-", \
     "--chdir", "/opt/app", "app.main:app"]
