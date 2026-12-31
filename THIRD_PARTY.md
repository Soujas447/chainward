# Third-party components

Direct dependencies, with versions and licences read from the installed packages. Transitive versions are pinned in `frontend/package-lock.json`.

| Package | Version | Licence | Used for |
|---|---|---|---|
| @fontsource-variable/figtree | 6.0.0 | OFL-1.1 | Console |
| @fontsource/ibm-plex-mono | 6.0.1 | OFL-1.1 | Console |
| @xyflow/react | 13.1.0 | MIT | Console |
| clsx | 2.1.1 | MIT | Console |
| lucide-react | 1.96.0 | ISC | Console |
| next | 16.5.3 | MIT | Console |
| radix-ui | 1.10.1 | MIT | Console |
| react | 19.3.1 | MIT | Console |
| react-dom | 19.3.1 | MIT | Console |
| sonner | 2.0.8 | MIT | Console |
| swr | 2.5.1 | MIT | Console |
| @playwright/test | 1.66.1 | Apache-2.0 | Build and test |
| @tailwindcss/postcss | 4.3.5 | MIT | Build and test |
| @types/node | 26.6.12 | MIT | Build and test |
| @types/react | 19.3.4 | MIT | Build and test |
| @types/react-dom | 19.3.0 | MIT | Build and test |
| tailwindcss | 4.3.5 | MIT | Build and test |
| typescript | 7.1.2 | Apache-2.0 | Build and test |
| vitest | 5.1.2 | MIT | Build and test |
| alembic | 1.20.1 | MIT | Control plane |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause | Control plane |
| fastapi | 0.170.3 | MIT | Control plane |
| httpx | 0.29.0 | BSD-3-Clause | Tests |
| networkx | 3.7 | BSD-3-Clause | Control plane |
| psycopg | 3.3.11 | LGPL-3.0-only | Control plane |
| pydantic | 2.14.4 | MIT | Control plane |
| pytest | 9.2.0 | MIT | Tests |
| pytest-xdist | 3.9.0 | MIT | Tests |
| SQLAlchemy | 2.1.10 | MIT | Control plane |
| uvicorn | 0.58.0 | BSD-3-Clause | Control plane |

The container images also use `node:22-slim`, `python:3.12-slim` and `postgres:17-alpine`.

- **Models and external APIs:** none by default. The live demonstration is set up for the Google Gemini API, and our measurements used Gemini 3.5 Flash-Lite through it. Qwen2.5-0.5B-Instruct was tried locally. If you configure a model endpoint, the AI roles send it the goal, agent descriptions, synthetic rows, audit event text, and credential IDs. Private keys are never sent.
- **AI assistance:** the code, tests, interface and documentation were written with Claude Code (Anthropic) during the submission window.
- **Hosting:** the live demonstration runs on Railway. The video is on YouTube.
- **Templates and copied code:** none.
