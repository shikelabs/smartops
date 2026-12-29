FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS codex-runtime

RUN npm install --global @openai/codex@0.150.1
RUN find /usr/local/lib/node_modules/@openai/codex -path '*/vendor/*/bin/codex' -type f -exec cp '{}' /usr/local/bin/codex-native ';'
RUN /usr/local/bin/codex-native --version

FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d

COPY --from=codex-runtime /usr/local/bin/codex-native /usr/local/bin/codex

WORKDIR /app
COPY center/backend/requirements.lock /app/center/backend/requirements.lock
RUN pip install --timeout 120 --retries 10 --no-cache-dir --require-hashes --only-binary=:all: -r /app/center/backend/requirements.lock && pip check
# Only the controlled builder installs packages. Check the runtime after removing its installers.
RUN python -m pip uninstall -y setuptools wheel pip && \
    python -c "from importlib.util import find_spec; import uvicorn; assert not any(find_spec(p) for p in ('pip', 'setuptools', 'wheel'))"
RUN codex --version

COPY pyproject.toml /app/pyproject.toml
COPY aiops_common /app/aiops_common
COPY center /app/center
COPY scripts/activate_center.py /app/scripts/activate_center.py
COPY scripts/manage_mfa.py /app/scripts/manage_mfa.py
COPY scripts/check_release_readiness.py /app/scripts/check_release_readiness.py
COPY scripts/migrate_database.py /app/scripts/migrate_database.py
COPY scripts/migration_contracts.py /app/scripts/migration_contracts.py
COPY scripts/migrate_secrets.py /app/scripts/migrate_secrets.py
COPY playbooks /app/playbooks
COPY rules /app/rules
EXPOSE 8000
CMD ["uvicorn", "center.backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
