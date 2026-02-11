# Cloudflare Deployment

## API (Worker + D1 + KV)

1. Create D1 and KV resources:

```bash
cd apps/api
wrangler d1 create tier3net
wrangler kv:namespace create CACHE
wrangler kv:namespace create CACHE --preview
```

2. Update `apps/api/wrangler.toml` with generated IDs and production origins.

3. Apply migrations remotely:

```bash
pnpm --filter @tier3net/api db:migrate:remote
```

4. Deploy Worker:

```bash
pnpm --filter @tier3net/api build
wrangler deploy
```

## Web (Cloudflare Pages)

1. Create a Pages project using `apps/web` as root.
2. Build command:

```bash
pnpm install --frozen-lockfile && pnpm --filter @tier3net/web build
```

3. Set `NEXT_PUBLIC_API_BASE` to the deployed Worker origin.
4. Deploy via Pages CI.
