FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS codex-runtime

RUN npm install --global @openai/codex@0.150.1
RUN find /usr/local/lib/node_modules/@openai/codex -path '*/vendor/*/bin/codex' -type f -exec cp '{}' /usr/local/bin/codex-native ';'
RUN /usr/local/bin/codex-native --version

FROM python:3.11-slim-bookworm@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254

COPY --from=codex-runtime /usr/local/bin/codex-native /usr/local/bin/codex

WORKDIR /app
COPY cloud/backend/requirements.lock /app/cloud/backend/requirements.lock
RUN pip install --timeout 120 --retries 10 --no-cache-dir --require-hashes --only-binary=:all: -r /app/cloud/backend/requirements.lock && pip check
# Only the controlled builder installs packages. Check the runtime after removing its installers.
RUN python -m pip uninstall -y setuptools wheel pip && \
    python -c "from importlib.util import find_spec; import uvicorn; assert not any(find_spec(p) for p in ('pip', 'setuptools', 'wheel'))"
RUN codex --version

COPY pyproject.toml /app/pyproject.toml
COPY aiops_common /app/aiops_common
COPY cloud /app/cloud
COPY scripts/manage_mfa.py /app/scripts/manage_mfa.py
COPY scripts/rotate_activation.py /app/scripts/rotate_activation.py
COPY scripts/check_release_readiness.py /app/scripts/check_release_readiness.py
COPY scripts/migrate_database.py /app/scripts/migrate_database.py
COPY scripts/migration_contracts.py /app/scripts/migration_contracts.py
EXPOSE 8001
CMD ["uvicorn", "cloud.backend.app.main:app", "--host", "0.0.0.0", "--port", "8001"]
