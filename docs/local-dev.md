# Local Development

## Prerequisites

- Node.js 20+
- pnpm 9+
- Wrangler CLI (installed via workspace devDependencies)

## Setup

1. Install dependencies:

```bash
pnpm install
```

2. Copy API environment file and edit values:

```bash
cp apps/api/.dev.vars.example apps/api/.dev.vars
```

3. Configure `apps/api/wrangler.toml` D1 and KV IDs.

4. Apply local D1 migrations:

```bash
pnpm --filter @tier3net/api db:migrate:local
```

5. Start web + api:

```bash
pnpm dev
```

## Validation

```bash
pnpm lint
pnpm typecheck
pnpm test
```
