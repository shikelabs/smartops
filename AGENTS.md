# Repository Guidelines

## Project Structure

- `center/` manages customer-local assets, incidents, approvals, execution, and audit.
- `cloud/` handles licensing and managed AI. Center calls the Cloud gateway. Upstream provider keys stay in Cloud.
- Both services use Python `backend/` and React/TypeScript `frontend/src/`.
- `aiops_common/` contains shared Python code. Rust Guard (`guard/`) enforces licenses, capabilities, quotas, and signatures.
- Keep detection rules in `rules/`, remediation playbooks in `playbooks/`, and deployment assets in `deploy/`.

## Local Development and Builds

From the root, use Python 3.11+, backend dependencies, pytest, Rust/Cargo, Node.js and pnpm.

- `uvicorn center.backend.app.main:app --reload --port 8000` starts Center.
- `uvicorn cloud.backend.app.main:app --reload --port 8001` starts Cloud.
- `(cd center/frontend && pnpm install && pnpm dev)` starts Vite. Substitute `cloud/frontend` for Cloud.
- Run `pnpm run build` inside each affected frontend to type-check and bundle it.

## Coding Style

Use four spaces and `snake_case` for Python functions and Rust functions. Use two spaces, PascalCase components, and camelCase helpers in TypeScript. Preserve English API and schema field names. On `wardfinch`, use 玄雀 WardFinch in Chinese and WardFinch in English. Ship new customer-facing copy in Simplified Chinese and English. Preserve Chinese defaults for existing users. Track milestones in both [Chinese](docs/zh-CN/implementation-plan.md) and [English](docs/en-US/implementation-plan.md).

## Testing and Agent Safety

Before editing, inspect `git status` and `git log -5 --oneline`. Preserve unrelated work. Start behavior changes with a failing test covering the production path.

- Add pytest cases in `tests/test_*.py`. Use `tests/fixtures/` for shared data. Run `python -m pytest tests/test_agent_action_worker.py` for focused checks and `python -m pytest` for the suite.
- With Chrome installed, run `pnpm --dir tests/ui install --frozen-lockfile` then `pnpm --dir tests/ui test` after building both consoles.
- Run `(cd guard && cargo test)` for Guard changes. Rehearse recovery as a non-root user with PostgreSQL 16 tools and `python tests/verify_postgres_restore.py`.

For Agents, runtime modes, migrations, queues, approvals, execution, managed AI, credentials, or deployment topology, follow the [SmartOps skill](.agents/skills/smartops-development/SKILL.md) and its [architecture checklist](.agents/skills/smartops-development/references/architecture-checklist.md). Keep diagnosis read-only. Only effective `active` mode permits Agent takeover of approvals or execution. Run the required check before finishing.

```bash
python .agents/skills/smartops-development/scripts/check_agent_invariants.py
```

Never expose secrets in Agent state, audit records, caches, memory, logs, prompts, or API responses.

## Commits and Pull Requests

Follow recent subjects such as `feat(risk): add versioned policy management` or `docs: update setup instructions`. Run `git diff --check`. Describe the change, affected services, and verification results. Link relevant issues and include screenshots for UI changes.
